Federation Sync
===============

Fetch the head first. Commit each batch before you fetch more. You SHOULD hold batch sizes near 100. Peers with other sizes still conform.

One cycle
=========

1. Refuse origins past the peer allow list.
2. Stop at once past a diverged mark.
3. Fetch the signed head for the origin.
4. Read your top stored sequence for the origin.
5. Stop when the head sequence is at or below your top sequence.
6. Cap one cycle at 10000 records past a gap of 100000.
7. Pin a fresh peer key through first trust only.
8. Check epoch hints against rotation records before you use them.
9. Fetch at most 100 records per range call.
10. Store each batch before you fetch the next one.
11. Send the head only with the batch that reaches the tip.
12. Drop the cycle past a wrong start sequence from the peer.
13. Keep stored batches past a conflict or a reject. Then stop.
14. Treat a reused event or article ID from the peer as divergence.
    Treat a broken article_num order the same way. Store the served
    bytes as evidence, mark the origin diverged, and halt for an
    operator. Neither case can resolve by retrying.
15. Dispatch stored records to local views at the end of the cycle.

Batch checks
============

1. Check the origin signature with the epoch key of each sequence.
2. Check the actor signature against the rebuilt intent.
3. Check chain links from the first sequence of the batch.
4. Write your own witness with the peer that you spoke to.
5. Keep upstream witnesses that name the same origin plus ID plus hash.
6. Skip your own key in the kept set.
7. Check article_num order before you store a batch. Read the board
   max plus one on each article. Read zero on each other record.
   Check signatures first, so a forgery still reports as a signature
   failure. Never re-judge a stored repeat.

Transitive learning
===================

1. Treat learned routes as advisory past the default policy. Dial none.
2. Past the opt-in policy, dial a learned route only when a trusted
   origin carried it. Trust static peers plus the trusted list.
3. Skip a route that names this relay. Skip an origin past the sync set.
4. Stop learning past the learned cap.
5. Check each learned dial target with the same guards as static peers.
   Pin the learned key through first trust on connect.
6. Read a learned origin as a peer after adoption.
7. Run route adoption after dispatch at the end of a clean cycle.
8. Run learned origins on the standard loop with standard backoff.
9. Add a learned origin to the read set when its sync starts. Dispatch
   its records, serve reads for it, and list it in ``known_origins``.
10. Drop a learned origin from the read set when its sync stops. Never
    drop a configured peer this way.
11. Never import punishments from a learned origin. The import policy
    names configured peers only.

Bridge adoption
===============

1. Read the ``bridges`` list of each peer manifest after connect. Read
   only its entries with status ``bound``. An ``unsynced`` entry states
   the peer's config, not a binding that it holds.
2. Treat it as advisory past the default policy. Adopt nothing.
3. Past the opt-in policy, adopt only from a trusted origin. Use the
   same trust set as route learning.
4. Adopt an origin that you sync already at once. Dial any other origin
   only through its live learned route, with every learned route guard.
   Past no route, keep it advisory.
5. Add an adopted origin to the read set. Add it to the preference list
   of the venue after the configured origins.
6. Hold adoptions in memory. Learn them again after a restart.
7. Take the venue type from the part of ``venue`` before ``@``. Ignore
   the ``type`` field of the entry.

Backoff and loops
=================

1. Run one loop per origin with a 300 second gap plus jitter.
2. Run on-demand sync through one shared queue.
3. Wait 30 seconds after a fault. Double the wait to a cap of 3600 seconds.
4. Clear backoff past a clean cycle.
