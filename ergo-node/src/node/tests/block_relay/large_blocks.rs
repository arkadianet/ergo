// ----- blocks of a chosen size -----

/// Register bytes of one filler output, close to the box size limit.
const FILLER_BYTES: usize = 3_900;
/// Above the smallest value a box of that size may hold.
const FILLER_VALUE: u64 = 2_000_000;

/// Mines blocks whose transactions section has about a chosen size.
struct FillerChain {
    source: NodeState,
    handle: MiningHandle,
    genesis: ergo_ser::ergo_box::ErgoBox,
    /// Outputs of the last filler transaction, spent by the next one.
    funds: Vec<ergo_ser::ergo_box::ErgoBox>,
}

/// The genesis box that pays for filler outputs of `bytes` per block.
fn filler_genesis(bytes: usize) -> ergo_ser::ergo_box::ErgoBox {
    let mut funds = spendable_box(0x51);
    funds.candidate.value = (bytes / FILLER_BYTES).max(1) as u64 * FILLER_VALUE;
    funds
}

impl FillerChain {
    fn new(dir: &Path, most_bytes: usize) -> Self {
        let funds = filler_genesis(most_bytes);
        let (source, handle) = devnet_node_with_boxes(dir, std::slice::from_ref(&funds));
        Self {
            source,
            handle,
            genesis: funds.clone(),
            funds: vec![funds],
        }
    }

    /// Mine and apply a block with about `bytes` of filler, at most what
    /// `new` was given; returns its id.
    fn mine(&mut self, bytes: usize) -> [u8; 32] {
        let filler = bytes / FILLER_BYTES;
        let entries = if filler == 0 {
            Vec::new()
        } else {
            vec![pooled(&self.respend(filler as u64))]
        };
        let (parent, height) = sync_handle_to_tip(&self.source, &self.handle);
        let intent = ergo_mining::engine::BuildIntent {
            private_transactions: std::sync::Arc::new(Vec::new()),
            operator_generation: self.handle.operator_generation(),
            operator_owned: true,
            expected_parent: parent,
            expected_height: height,
            mempool: std::sync::Arc::new(ergo_mempool::MempoolReadSnapshot::from_entries(entries)),
            miner_pk: MINER_PK,
            reason: BuildReason::Tip,
        };
        let outcome = ergo_mining::engine::build_and_publish(
            &self.source.store.as_utxo().unwrap().reader_handle(),
            &self.handle,
            &intent,
            ergo_mining::candidate::BuildMode::Full,
            None,
            wall_clock_ms,
            |_, _| Vec::new(),
            &mut None,
        )
        .unwrap();
        assert!(
            matches!(outcome, ergo_mining::engine::BuildOutcome::Published { .. }),
            "{outcome:?}"
        );
        let mined = solve(&self.source, &self.handle, 0);
        submit_solution(&mut self.source, &self.handle, mined.nonce).unwrap();
        assert_eq!(
            self.source.store.chain_state_meta().best_full_block_id,
            mined.id
        );
        mined.id
    }

    /// Spend every filler output into `count` new ones; the last also takes
    /// what is left.
    fn respend(&mut self, count: u64) -> ergo_ser::transaction::Transaction {
        use ergo_ser::sigma_type::SigmaType;
        use ergo_ser::sigma_value::{CollValue, SigmaValue};
        let total: u64 = self.funds.iter().map(|b| b.candidate.value).sum();
        let mut output = spendable_box(0).candidate;
        output = ergo_ser::ergo_box::ErgoBoxCandidate::new(
            FILLER_VALUE,
            output.ergo_tree().clone(),
            0,
            vec![],
            ergo_ser::register::AdditionalRegisters {
                registers: vec![ergo_ser::register::RegisterValue {
                    tpe: SigmaType::SColl(SigmaType::SByte.into()),
                    value: SigmaValue::Coll(CollValue::Bytes(vec![0x5A; FILLER_BYTES])),
                }],
            },
        )
        .unwrap();
        let mut outputs = vec![output; count as usize];
        outputs[0].value = total - (count - 1) * FILLER_VALUE;
        let tx = ergo_ser::transaction::Transaction {
            inputs: self
                .funds
                .iter()
                .map(|b| ergo_ser::input::Input {
                    box_id: b.box_id().unwrap(),
                    spending_proof: ergo_ser::input::SpendingProof::new(
                        Vec::new(),
                        ergo_ser::input::ContextExtension::empty(),
                    )
                    .unwrap(),
                })
                .collect(),
            data_inputs: vec![],
            output_candidates: outputs,
        };
        let id = ergo_ser::transaction::transaction_id(&tx).unwrap();
        self.funds = tx
            .output_candidates
            .iter()
            .enumerate()
            .map(|(index, candidate)| {
                ergo_ser::ergo_box::ErgoBox::new(candidate.clone(), id, index as u16)
            })
            .collect();
        tx
    }
}

// ----- syncing from few peers that take their time -----

/// One tenth of real sizes and rates, so the blocks stay small.
const SCALE: u64 = 10;
/// Size at which a peer goes on in another message; Scala's 2 MB.
const PART_BYTES: usize = 2_000_000 / SCALE as usize;
/// The most a peer that sends one message per request puts into it.
const ONE_MESSAGE_BYTES: usize = 8_000_000 / SCALE as usize;

/// How a peer answers a request.
#[derive(Clone, Copy, PartialEq)]
enum Answers {
    /// Everything asked for, in as many messages as it takes, like Scala.
    InParts,
    /// What fits one message.
    OneMessage,
}

/// A peer that answers every request, in order, over a slow line.
struct Supplier {
    addr: std::net::SocketAddr,
    requests: crate::peer_loop::outbound::Receiver,
    /// Messages on the line, with the times their first and last byte arrive.
    line: std::collections::VecDeque<(Instant, Instant, Vec<u8>)>,
    received: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Bytes of messages the node has read.
    read: u64,
    /// Bytes per second of its line.
    rate: u64,
}

/// A node that syncs from simulated peers. Time is virtual, and the node does
/// one thing after another, as its loop does.
struct SlowSync {
    node: NodeState,
    now: Instant,
    started: Instant,
    next_tick: Instant,
    /// Whether the last step was a tick.
    ticked: bool,
    read_to: Instant,
    suppliers: Vec<Supplier>,
    sections: std::collections::HashMap<[u8; 32], Vec<u8>>,
    /// What applying one block costs the node.
    block_time: Duration,
    answers: Answers,
    asked: usize,
}

impl SlowSync {
    /// A node that has the headers of `chain` and gets its blocks from
    /// `suppliers` peers.
    fn new(
        dir: &Path,
        chain: &FillerChain,
        blocks: &[[u8; 32]],
        suppliers: u8,
        rate: u64,
        block_time: Duration,
    ) -> Self {
        std::fs::create_dir(dir.join("node")).unwrap();
        let genesis = chain.genesis.clone();
        let (mut node, _) = devnet_node_with_boxes(&dir.join("node"), &[genesis]);
        node.throttle = ThroughputLimiter::new(ergo_p2p::throttle::ThroughputLimits {
            max_bytes_per_window: 20_000_000 / SCALE,
            ..Default::default()
        });
        let mut sections = std::collections::HashMap::new();
        for id in blocks {
            process_header(
                &mut node,
                &chain.source.store.get_header(id).unwrap().unwrap(),
            );
            for (_, ids) in stored_inventory(&chain.source, *id).into_iter().skip(1) {
                let bytes = chain.source.store.get_block_section(&ids[0]).unwrap();
                sections.insert(ids[0], bytes.unwrap());
            }
        }
        node.coordinator
            .sync_state_mut()
            .mark_headers_chain_synced();
        // The peers keep all blocks, as this node says of itself.
        node.our_handshake.peer_spec.features = vec![ergo_p2p::handshake::PeerFeature::Mode {
            state_type: 0,
            verify_tx: true,
            nipopow: None,
            blocks_to_keep: -1,
        }];
        // Ahead of the real clock, which some of the node's code reads too,
        // however long the test takes.
        let now = Instant::now() + Duration::from_secs(3600);
        let suppliers = (1..=suppliers)
            .map(|n| {
                let addr = std::net::SocketAddr::from(([10, 1, n, 1], 9030));
                let _ = connect_test_peer(&mut node, addr, now);
                // As many messages as a real connection queues: blocks
                // applied near the tip are announced in one go.
                let (outbound_tx, requests) =
                    crate::peer_loop::outbound::channel(crate::peer_loop::outbound::MAX_MESSAGES);
                node.registry.peers.get_mut(&addr).unwrap().outbound_tx = outbound_tx;
                let (received, _) = node.peer_manager.get(&addr).unwrap().byte_counters();
                Supplier {
                    addr,
                    requests,
                    line: Default::default(),
                    received,
                    read: 0,
                    rate,
                }
            })
            .collect();
        Self {
            node,
            now,
            started: now,
            next_tick: now,
            ticked: false,
            read_to: now,
            suppliers,
            sections,
            block_time,
            answers: Answers::InParts,
            asked: 0,
        }
    }

    fn height(&self) -> u32 {
        self.node.store.chain_state_meta().best_full_block_height
    }

    /// Put the answers to new requests on the lines.
    fn answer(&mut self) {
        for supplier in &mut self.suppliers {
            while let Ok(frame) = supplier.requests.try_recv() {
                if frame.code != message::CODE_REQUEST_MODIFIER {
                    continue;
                }
                let inv = message::deserialize_inv(&frame.payload).unwrap();
                if inv.type_id == 102 {
                    self.asked += inv.ids.len();
                }
                let limit = match self.answers {
                    Answers::InParts => PART_BYTES,
                    Answers::OneMessage => ONE_MESSAGE_BYTES,
                };
                let mut parts: Vec<Vec<([u8; 32], Vec<u8>)>> = vec![Vec::new()];
                let mut size = 0;
                for id in inv.ids {
                    let bytes = self.sections[&id].clone();
                    if size > 0 && size + bytes.len() > limit {
                        parts.push(Vec::new());
                        size = 0;
                    }
                    size += bytes.len();
                    parts.last_mut().unwrap().push((id, bytes));
                }
                if self.answers == Answers::OneMessage {
                    parts.truncate(1);
                }
                for modifiers in parts {
                    let payload = message::serialize_modifiers(&ergo_p2p::types::ModifiersData {
                        type_id: inv.type_id,
                        modifiers,
                    })
                    .unwrap();
                    let from = supplier
                        .line
                        .back()
                        .map_or(self.now, |last| last.1)
                        .max(self.now);
                    let to =
                        from + Duration::from_secs_f64(payload.len() as f64 / supplier.rate as f64);
                    supplier.line.push_back((from, to, payload));
                }
            }
        }
    }

    /// Handle what comes next, a tick or a message.
    fn step(&mut self) {
        let next = self
            .suppliers
            .iter()
            .enumerate()
            .filter_map(|(i, s)| Some((s.line.front()?.1, i)))
            .min();
        let before = self.height();
        // The loop picks among what is due without preference: take turns.
        let both_due = self.next_tick <= self.now && next.is_some_and(|(at, _)| at <= self.now);
        self.ticked = if both_due {
            !self.ticked
        } else {
            next.is_none_or(|(at, _)| at > self.next_tick)
        };
        match next.filter(|_| !self.ticked) {
            Some((at, i)) => {
                self.now = self.now.max(at);
                let supplier = &mut self.suppliers[i];
                let (_, arrived, payload) = supplier.line.pop_front().unwrap();
                supplier.read += payload.len() as u64;
                self.read_to = self.read_to.max(arrived);
                let peer = supplier.addr;
                let delivery = self.node.coordinator.delivery_mut();
                delivery.set_arrived_at(Some(arrived));
                let actions = handle_message(
                    &mut self.node,
                    peer,
                    message::CODE_MODIFIER,
                    &payload,
                    self.now,
                );
                flush_actions(&mut self.node, actions);
            }
            None => {
                self.now = self.now.max(self.next_tick);
                for s in &self.suppliers {
                    let arriving = s.line.front().map_or(0, |(from, _, payload)| {
                        let since = self.now.saturating_duration_since(*from).as_secs_f64();
                        ((since * s.rate as f64) as u64).min(payload.len() as u64)
                    });
                    s.received
                        .fetch_max(s.read + arriving, std::sync::atomic::Ordering::Relaxed);
                }
                let waiting = next.is_some_and(|(at, _)| at <= self.now);
                self.node
                    .coordinator
                    .set_messages_read_to(waiting.then_some(self.read_to));
                handle_sync_tick_at(&mut self.node, self.now);
                self.next_tick = self.now + Duration::from_secs(1);
            }
        }
        self.now += self.block_time * (self.height() - before);
        self.answer();
    }

    /// Seconds until the block at `height` is applied.
    fn seconds_until(&mut self, height: u32, limit: u64) -> Option<u64> {
        while self.height() < height {
            if self.now - self.started > Duration::from_secs(limit) {
                return None;
            }
            self.step();
        }
        Some((self.now - self.started).as_secs())
    }

    fn assert_nobody_blamed(&self) {
        for s in &self.suppliers {
            let peer = self.node.peer_manager.get(&s.addr).expect("connected");
            assert_eq!(peer.score.raw_score(), 0, "{} is blamed", s.addr);
            assert_eq!(peer.delivery_failure_streak(), 0);
        }
    }
}

/// `count` blocks of about `bytes` each.
fn filler_blocks(dir: &Path, count: usize, bytes: usize) -> (FillerChain, Vec<[u8; 32]>) {
    std::fs::create_dir(dir.join("source")).unwrap();
    let mut chain = FillerChain::new(&dir.join("source"), bytes);
    let blocks = (0..count).map(|_| chain.mine(bytes)).collect();
    (chain, blocks)
}

const LARGE: usize = 100_000;

#[test]
fn large_blocks_sync_from_few_peers_at_the_speed_of_their_lines() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, blocks) = filler_blocks(dir.path(), 120, LARGE);
    let rate = 5_000_000 / SCALE;
    for suppliers in [1u8, 2, 3] {
        let dir = tempfile::tempdir().unwrap();
        let mut sync = SlowSync::new(dir.path(), &chain, &blocks, suppliers, rate, Duration::ZERO);
        let seconds = sync.seconds_until(120, 600);
        let at_best = (120 * LARGE) as u64 / (rate * u64::from(suppliers));
        assert!(
            seconds.is_some_and(|s| s <= at_best + 5),
            "{suppliers} peers: {seconds:?} s, {at_best} s at best"
        );
        assert!(sync.asked <= 130, "{} sections asked for", sync.asked);
        sync.assert_nobody_blamed();
    }
}

#[test]
fn a_busy_node_does_not_blame_its_peers_or_ask_twice() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, blocks) = filler_blocks(dir.path(), 60, LARGE);
    for suppliers in [2u8, 3] {
        let dir = tempfile::tempdir().unwrap();
        let block_time = Duration::from_millis(700);
        let rate = 20_000_000 / SCALE;
        let mut sync = SlowSync::new(dir.path(), &chain, &blocks, suppliers, rate, block_time);
        let seconds = sync.seconds_until(60, 600);
        assert!(seconds.is_some_and(|s| s <= 50), "{seconds:?}");
        assert!(sync.asked <= 66, "{} sections asked for", sync.asked);
        sync.assert_nobody_blamed();
    }
}

/// Its line delivers something all the time, so it never counts as silent.
#[test]
fn one_slow_peer_does_not_hold_up_the_others() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, blocks) = filler_blocks(dir.path(), 120, LARGE);
    let rate = 5_000_000 / SCALE;
    let mut sync = SlowSync::new(dir.path(), &chain, &blocks, 3, rate, Duration::ZERO);
    sync.suppliers[0].rate = rate / 10;
    let seconds = sync.seconds_until(120, 600);
    assert!(seconds.is_some_and(|s| s <= 30), "{seconds:?}, 12 at best");
    assert!(sync.asked <= 160, "{} sections asked for", sync.asked);
    sync.assert_nobody_blamed();
}

#[test]
fn a_change_from_small_to_large_blocks_does_not_stop_the_sync() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("source")).unwrap();
    let mut chain = FillerChain::new(&dir.path().join("source"), LARGE);
    let blocks: Vec<_> = (0..260)
        .map(|n| chain.mine(if n < 120 { 0 } else { LARGE }))
        .collect();
    let rate = 5_000_000 / SCALE;
    let mut sync = SlowSync::new(dir.path(), &chain, &blocks, 2, rate, Duration::ZERO);
    let seconds = sync.seconds_until(260, 600);
    assert!(seconds.is_some_and(|s| s <= 22), "{seconds:?}, 14 at best");
    assert!(sync.asked <= 280, "{} sections asked for", sync.asked);
    sync.assert_nobody_blamed();
}

#[test]
fn sections_left_out_of_an_answer_are_asked_for_again_soon() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, blocks) = filler_blocks(dir.path(), 120, LARGE);
    let rate = 5_000_000 / SCALE;
    for suppliers in [1u8, 2] {
        let dir = tempfile::tempdir().unwrap();
        let mut sync = SlowSync::new(dir.path(), &chain, &blocks, suppliers, rate, Duration::ZERO);
        sync.answers = Answers::OneMessage;
        let seconds = sync.seconds_until(120, 600);
        let at_best = (120 * LARGE) as u64 / (rate * u64::from(suppliers));
        assert!(
            seconds.is_some_and(|s| s <= at_best + 8),
            "{suppliers} peers: {seconds:?} s, {at_best} s at best"
        );
        sync.assert_nobody_blamed();
    }
}

// ----- applying blocks in turns -----

#[test]
fn applying_stops_when_the_turn_is_over_and_goes_on_in_the_next() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, blocks) = filler_blocks(dir.path(), 4, 0);
    std::fs::create_dir(dir.path().join("node")).unwrap();
    let genesis = std::slice::from_ref(&chain.genesis);
    let (mut node, _) = devnet_node_with_boxes(&dir.path().join("node"), genesis);
    for id in &blocks {
        copy_remote_block(&chain.source, &mut node, *id);
    }
    let height = |node: &NodeState| node.store.chain_state_meta().best_full_block_height;
    for applied in 1..=3 {
        // A turn that is over at once still applies a block.
        node.executor.set_apply_until(Some(Instant::now()));
        super::super::sync_tick::continue_applying(&mut node);
        assert_eq!(height(&node), applied);
        assert!(node.executor.apply_paused());
        super::super::sync_tick::continue_applying(&mut node);
        assert_eq!(height(&node), applied, "one turn is one turn");
    }
    node.executor
        .set_apply_until(Some(Instant::now() + Duration::from_secs(600)));
    super::super::sync_tick::continue_applying(&mut node);
    assert_eq!(height(&node), 4);
    assert!(!node.executor.apply_paused());
}

#[test]
fn a_branch_switch_is_not_left_at_a_lower_height() {
    let dir = tempfile::tempdir().unwrap();
    let (mut source, handle) = devnet_node(dir.path());
    let (mut other, other_handle) = named_devnet_node(dir.path(), "other");
    let (mut node, _) = named_devnet_node(dir.path(), "node");
    let parent = mine_and_apply(&mut source, &handle);
    copy_remote_block(&source, &mut other, parent);
    drain_prepared(&mut other);
    copy_remote_block(&source, &mut node, parent);
    for _ in 0..2 {
        let own = mine_and_apply(&mut source, &handle);
        copy_remote_block(&source, &mut node, own);
    }
    drain_prepared(&mut node);
    let branch: Vec<_> = (0..3)
        .map(|_| mine_and_apply(&mut other, &other_handle))
        .collect();
    for id in &branch {
        copy_remote_block(&other, &mut node, *id);
    }
    let tip = |node: &NodeState| node.store.chain_state_meta().best_full_block_id;
    assert_ne!(tip(&node), branch[1]);
    node.executor.set_apply_until(Some(Instant::now()));
    super::super::sync_tick::continue_applying(&mut node);
    assert_eq!(tip(&node), branch[1], "as high as before the switch");
    assert!(node.executor.apply_paused());
    node.executor.set_apply_until(None);
    super::super::sync_tick::continue_applying(&mut node);
    assert_eq!(tip(&node), branch[2]);
}
