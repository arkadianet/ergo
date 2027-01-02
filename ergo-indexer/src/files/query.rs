//! One request pins both the state transaction and the index generation.
//! The live handle opens a view lazily, including when the route gate
//! performs the first read.
use super::{Chain, List, Numbers, Publication, Selection, Snapshot, View};
use ergo_indexer_types::*;
use ergo_state::reader::ChainStoreReader;
use std::sync::{Arc, OnceLock};

type Answer<T> = Result<T, IndexerReadError>;
const LAG: u32 = 2;

struct Pinned<S> {
    chain: S,
    view: Arc<View>,
}

pub struct Queries<S = Chain> {
    publication: Publication,
    open: Arc<dyn Fn() -> std::io::Result<S> + Send + Sync>,
    request: Option<OnceLock<Arc<Pinned<S>>>>,
}

fn failed(error: std::io::Error) -> IndexerReadError {
    IndexerReadError::temporary(error.to_string())
}

fn latest(count: u64, p: Page) -> Vec<u64> {
    let end = count.saturating_sub(u64::from(p.offset));
    (end.saturating_sub(u64::from(p.limit))..end)
        .rev()
        .collect()
}

fn slice<T>(numbers: Numbers, rows: Vec<T>) -> Slice<T> {
    Slice {
        next: numbers.rows.last().copied().filter(|_| numbers.more),
        scanned: (numbers.rows.len() as u32).saturating_add(u32::from(numbers.more)),
        rows,
    }
}

impl Queries<Chain> {
    pub fn new(publication: Publication, reader: ChainStoreReader) -> Self {
        Self::from_source(publication, move || Chain::open(&reader))
    }
}

impl<S: Snapshot> Queries<S> {
    pub(super) fn from_source(
        publication: Publication,
        open: impl Fn() -> std::io::Result<S> + Send + Sync + 'static,
    ) -> Self {
        Self {
            publication,
            open: Arc::new(open),
            request: None,
        }
    }

    fn pin(&self) -> Answer<Arc<Pinned<S>>> {
        let load = || {
            let chain = (self.open)().map_err(failed)?;
            let view = self
                .publication
                .pin(&chain, LAG)
                .map_err(failed)?
                .ok_or_else(IndexerReadError::store_unavailable)?;
            Ok(Arc::new(Pinned { chain, view }))
        };
        let Some(lock) = &self.request else {
            return load();
        };
        if let Some(pinned) = lock.get() {
            return Ok(pinned.clone());
        }
        // The file index may become available during a request. Leave
        // failed opens retryable and reuse the first pair that succeeded.
        let pinned = load()?;
        Ok(lock.get_or_init(|| pinned).clone())
    }

    fn page(
        &self,
        owner: BoxOwner,
        budget: Option<u64>,
        page: Page,
        dir: SortDir,
    ) -> Answer<Vec<IndexedBoxDto>> {
        let p = self.pin()?;
        let numbers = p
            .view
            .page(
                List::Boxes(owner),
                Selection {
                    page,
                    dir,
                    after: None,
                },
                budget,
                false,
                false,
            )
            .map_err(failed)?
            .ok_or_else(IndexerReadError::scan_limit_exceeded)?;
        p.view.boxes(&p.chain, &numbers.rows).map_err(failed)
    }

    fn count(&self, owner: BoxOwner) -> Answer<u64> {
        self.pin()?.view.count(List::Boxes(owner)).map_err(failed)
    }

    fn rent(
        &self,
        heights: std::ops::RangeInclusive<u32>,
        after: Option<(u32, i64)>,
        page: Page,
        dir: SortDir,
        budget: u64,
    ) -> Answer<(Vec<StorageRentEligibleDto>, u64)> {
        self.pin()?
            .view
            .rent(heights, after, page, dir, budget)
            .map_err(failed)?
            .ok_or_else(IndexerReadError::scan_limit_exceeded)
    }
}

impl<S: Snapshot + Send + Sync + 'static> IndexerQuery for Queries<S> {
    fn request_view(&self) -> Option<Arc<dyn IndexerQuery>> {
        if self.request.is_some() {
            return None;
        }
        Some(Arc::new(Self {
            publication: self.publication.clone(),
            open: self.open.clone(),
            request: Some(OnceLock::new()),
        }))
    }

    fn indexed_height(&self) -> u64 {
        let height = if self.request.is_some() {
            self.pin().ok().map(|p| p.view.tip().anchor.height)
        } else {
            None
        };
        u64::from(height.unwrap_or_else(|| self.publication.height()))
    }

    fn status(&self) -> IndexerStatus {
        // Heartbeats never open state transactions. A request still
        // checks the exact applied branch before admitting any read.
        if self.request.as_ref().map_or_else(
            || self.publication.available(),
            |_| {
                self.pin()
                    .is_ok_and(|p| p.view.tip().anchor == p.chain.tip())
            },
        ) {
            IndexerStatus::CaughtUp
        } else {
            IndexerStatus::Syncing
        }
    }

    fn health(&self) -> Answer<IndexerHealthDto> {
        let mut health = IndexerHealthDto::default();
        match self.pin() {
            Ok(view) => {
                let tip = view.view.tip();
                health.global_boxes = tip.next_box;
                health.global_txs = tip.next_tx;
            }
            Err(e) if e.is_store_unavailable() => {}
            Err(e) => return Err(e),
        }
        Ok(health)
    }

    fn indexed_tip(&self) -> Answer<Option<(u64, HeaderId)>> {
        let at = self.pin()?.view.tip().anchor;
        Ok((at.height > 0).then_some((u64::from(at.height), HeaderId::from_bytes(at.head))))
    }

    fn indexed_header(&self, height: u32) -> Answer<Option<HeaderId>> {
        let p = self.pin()?;
        if height == 0 || height > p.view.tip().anchor.height {
            return Err(IndexerReadError::temporary(
                "transaction outside the pinned index",
            ));
        }
        let head = p
            .chain
            .applied(height)
            .map_err(failed)?
            .ok_or_else(|| IndexerReadError::temporary("missing applied transaction header"))?;
        Ok(Some(HeaderId::from_bytes(head)))
    }

    fn box_by_id(&self, id: &BoxId) -> Answer<Option<IndexedBoxDto>> {
        let p = self.pin()?;
        p.view.box_by_id(&p.chain, id.as_bytes()).map_err(failed)
    }

    fn box_by_global_index(&self, n: u64) -> Answer<Option<IndexedBoxDto>> {
        let p = self.pin()?;
        if n >= p.view.tip().next_box {
            return Ok(None);
        }
        Ok(p.view.boxes(&p.chain, &[n]).map_err(failed)?.pop())
    }

    fn transaction_boxes(&self, numbers: &[u64]) -> Answer<Vec<Option<IndexedBoxDto>>> {
        let p = self.pin()?;
        p.view
            .transaction_boxes(&p.chain, numbers)
            .map(|rows| rows.into_iter().map(Some).collect())
            .map_err(failed)
    }

    fn boxes_by_global_range(&self, lo: u64, hi: u64) -> Answer<Vec<IndexedBoxDto>> {
        let p = self.pin()?;
        let numbers = (lo..hi.min(p.view.tip().next_box)).collect::<Vec<_>>();
        p.view.boxes(&p.chain, &numbers).map_err(failed)
    }

    fn boxes_latest_paged(&self, page: Page) -> Answer<Vec<IndexedBoxDto>> {
        let p = self.pin()?;
        p.view
            .boxes(&p.chain, &latest(p.view.tip().next_box, page))
            .map_err(failed)
    }

    fn tx_by_id(&self, id: &TxId) -> Answer<Option<IndexedTxDto>> {
        let p = self.pin()?;
        p.view
            .transaction_by_id(&p.chain, id.as_bytes())
            .map_err(failed)
    }

    fn txs_by_ids(&self, ids: &[TxId]) -> Answer<Option<Vec<IndexedTxDto>>> {
        let p = self.pin()?;
        p.view.transactions_by_id(&p.chain, ids).map_err(failed)
    }

    fn tx_by_global_index(&self, n: u64) -> Answer<Option<IndexedTxDto>> {
        let p = self.pin()?;
        if n >= p.view.tip().next_tx {
            return Ok(None);
        }
        Ok(p.view.transactions(&p.chain, &[n]).map_err(failed)?.pop())
    }

    fn txs_by_global_range(&self, lo: u64, hi: u64) -> Answer<Vec<IndexedTxDto>> {
        let p = self.pin()?;
        let numbers = (lo..hi.min(p.view.tip().next_tx)).collect::<Vec<_>>();
        p.view.transactions(&p.chain, &numbers).map_err(failed)
    }

    fn txs_latest_paged(&self, page: Page) -> Answer<Vec<IndexedTxDto>> {
        let p = self.pin()?;
        p.view
            .transactions(&p.chain, &latest(p.view.tip().next_tx, page))
            .map_err(failed)
    }

    fn address_balance(&self, hash: &TreeHash) -> Answer<Option<BalanceDto>> {
        self.pin()?.view.balance(hash.as_bytes()).map_err(failed)
    }
    fn address_txs_paged(
        &self,
        hash: &TreeHash,
        page: Page,
        dir: SortDir,
    ) -> Answer<Vec<IndexedTxDto>> {
        let p = self.pin()?;
        let numbers = p
            .view
            .numbers(
                List::Transactions(*hash.as_bytes()),
                Selection {
                    page,
                    dir,
                    after: None,
                },
            )
            .map_err(failed)?;
        p.view.transactions(&p.chain, &numbers.rows).map_err(failed)
    }
    fn address_total_txs(&self, hash: &TreeHash) -> Answer<u64> {
        self.pin()?
            .view
            .count(List::Transactions(*hash.as_bytes()))
            .map_err(failed)
    }
    fn token_by_id(&self, id: &TokenId) -> Answer<Option<IndexedTokenDto>> {
        self.pin()?.view.token(id.as_bytes()).map_err(failed)
    }
    fn tokens_by_ids(&self, ids: &[TokenId]) -> Answer<Vec<IndexedTokenDto>> {
        let p = self.pin()?;
        ids.iter()
            .filter_map(|id| p.view.token(id.as_bytes()).transpose())
            .collect::<std::io::Result<_>>()
            .map_err(failed)
    }

    fn address_boxes_paged(
        &self,
        id: &TreeHash,
        page: Page,
        dir: SortDir,
    ) -> Answer<Vec<IndexedBoxDto>> {
        self.page(BoxOwner::Address(*id), None, page, dir)
    }
    fn address_unspent_paged(
        &self,
        id: &TreeHash,
        page: Page,
        dir: SortDir,
    ) -> Answer<Vec<IndexedBoxDto>> {
        self.page(BoxOwner::Address(*id), Some(u64::MAX), page, dir)
    }
    fn address_unspent_paged_with_budget(
        &self,
        id: &TreeHash,
        page: Page,
        dir: SortDir,
        max: u32,
    ) -> Answer<Vec<IndexedBoxDto>> {
        self.page(BoxOwner::Address(*id), Some(u64::from(max)), page, dir)
    }
    fn address_total_boxes(&self, id: &TreeHash) -> Answer<u64> {
        self.count(BoxOwner::Address(*id))
    }

    fn template_boxes_paged(&self, id: &TemplateHash, page: Page) -> Answer<Vec<IndexedBoxDto>> {
        self.page(BoxOwner::Template(*id), None, page, SortDir::Desc)
    }
    fn template_unspent_paged(
        &self,
        id: &TemplateHash,
        page: Page,
        dir: SortDir,
    ) -> Answer<Vec<IndexedBoxDto>> {
        self.page(BoxOwner::Template(*id), Some(u64::MAX), page, dir)
    }
    fn template_unspent_paged_with_budget(
        &self,
        id: &TemplateHash,
        page: Page,
        dir: SortDir,
        max: u32,
    ) -> Answer<Vec<IndexedBoxDto>> {
        self.page(BoxOwner::Template(*id), Some(u64::from(max)), page, dir)
    }
    fn template_total_boxes(&self, id: &TemplateHash) -> Answer<u64> {
        self.count(BoxOwner::Template(*id))
    }

    fn token_boxes_paged(&self, id: &TokenId, page: Page) -> Answer<Vec<IndexedBoxDto>> {
        self.page(BoxOwner::Token(*id), None, page, SortDir::Desc)
    }
    fn token_unspent_paged(
        &self,
        id: &TokenId,
        page: Page,
        dir: SortDir,
    ) -> Answer<Vec<IndexedBoxDto>> {
        self.page(BoxOwner::Token(*id), Some(u64::MAX), page, dir)
    }
    fn token_unspent_paged_with_budget(
        &self,
        id: &TokenId,
        page: Page,
        dir: SortDir,
        max: u32,
    ) -> Answer<Vec<IndexedBoxDto>> {
        self.page(BoxOwner::Token(*id), Some(u64::from(max)), page, dir)
    }
    fn token_total_boxes(&self, id: &TokenId) -> Answer<u64> {
        self.count(BoxOwner::Token(*id))
    }

    fn boxes_after(
        &self,
        owner: BoxOwner,
        unspent: bool,
        after: Option<u64>,
        limit: u32,
        dir: SortDir,
        max: u32,
    ) -> Answer<Slice<IndexedBoxDto>> {
        let p = self.pin()?;
        let selection = Selection {
            page: Page { offset: 0, limit },
            dir,
            after,
        };
        let numbers = p
            .view
            .page(
                List::Boxes(owner),
                selection,
                unspent.then_some(u64::from(max)),
                true,
                true,
            )
            .map_err(failed)?
            .ok_or_else(IndexerReadError::scan_limit_exceeded)?;
        let rows = p.view.boxes(&p.chain, &numbers.rows).map_err(failed)?;
        Ok(slice(numbers, rows))
    }

    fn address_txs_after(
        &self,
        hash: &TreeHash,
        after: Option<u64>,
        limit: u32,
        dir: SortDir,
    ) -> Answer<Slice<IndexedTxDto>> {
        let p = self.pin()?;
        let selection = Selection {
            page: Page { offset: 0, limit },
            dir,
            after,
        };
        let numbers = p
            .view
            .numbers(List::Transactions(*hash.as_bytes()), selection)
            .map_err(failed)?;
        let rows = p
            .view
            .transactions(&p.chain, &numbers.rows)
            .map_err(failed)?;
        Ok(slice(numbers, rows))
    }

    fn rent_candidates(
        &self,
        cutoff: u32,
        after: Option<(u32, i64)>,
        limit: u32,
    ) -> Answer<Vec<StorageRentEligibleDto>> {
        self.pin()?
            .view
            .rent_candidates(cutoff, after, limit)
            .map_err(failed)
    }
    fn storage_rent_after(
        &self,
        lo: u32,
        hi: u32,
        after: Option<(u32, i64)>,
        limit: u32,
        dir: SortDir,
        max: u32,
    ) -> Answer<(Vec<StorageRentEligibleDto>, u64)> {
        self.rent(
            lo..=hi,
            after,
            Page { offset: 0, limit },
            dir,
            u64::from(max),
        )
    }
    fn storage_rent_eligible_paged(
        &self,
        cutoff: u32,
        page: Page,
        dir: SortDir,
    ) -> Answer<Vec<StorageRentEligibleDto>> {
        self.storage_rent_in_creation_range(0, cutoff, page, dir)
    }
    fn storage_rent_eligible_total(&self, cutoff: u32) -> Answer<u64> {
        self.storage_rent_total_in_creation_range(0, cutoff)
    }
    fn storage_rent_in_creation_range(
        &self,
        lo: u32,
        hi: u32,
        page: Page,
        dir: SortDir,
    ) -> Answer<Vec<StorageRentEligibleDto>> {
        self.pin()?
            .view
            .rent_rows(lo..=hi, None, page, dir, None)
            .map_err(failed)?
            .map(|(rows, _)| rows)
            .ok_or_else(IndexerReadError::scan_limit_exceeded)
    }
    fn storage_rent_page_with_budget(
        &self,
        lo: u32,
        hi: u32,
        page: Page,
        dir: SortDir,
        max: u32,
    ) -> Answer<(Vec<StorageRentEligibleDto>, u64)> {
        self.rent(lo..=hi, None, page, dir, u64::from(max))
    }
    fn storage_rent_total_in_creation_range(&self, lo: u32, hi: u32) -> Answer<u64> {
        self.rent(
            lo..=hi,
            None,
            Page {
                offset: 0,
                limit: 0,
            },
            SortDir::Asc,
            u64::MAX,
        )
        .map(|(_, total)| total)
    }
}
