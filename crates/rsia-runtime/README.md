# rsia-runtime

The Turn engine. Hosts inject eleven ports: provider, tool executor, event
sink, notice sink, session store, meter, session meter, clock, id source, log,
and compaction.

The crate depends only on `rsia-protocol`, `rsia-extension`, and `rsia-core`.
