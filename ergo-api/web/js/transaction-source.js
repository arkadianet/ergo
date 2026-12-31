import { lookupJson } from './api-client.js';

// The native answer says itself whether the transaction is confirmed; the two
// others add what the page shows beyond it.
export async function loadTransaction(id, read = lookupJson) {
  const results = await Promise.allSettled([
    read(`/blockchain/transaction/byId/${id}`),
    read(`/transactions/unconfirmed/byTransactionId/${id}`),
    read(`/api/v1/transactions/${id}`),
  ]);
  const [rich, pool, slim] = results.map((r) => r.status === 'fulfilled' ? r.value : null);
  const failures = results.filter((r) => r.status === 'rejected').map((r) => r.reason);
  const status = rich ? 'confirmed' : pool ? 'unconfirmed' : slim ? (slim.confirmed ? 'confirmed' : 'unconfirmed') : failures.length ? 'unavailable' : 'absent';
  return { rich, pool, slim, status, failures };
}
