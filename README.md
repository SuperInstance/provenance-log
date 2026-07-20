# provenance-log

**Append-only, SHA-256 hash-chained log.** A small, honest building block
for systems that must answer: *what happened, in what order, and has
anyone touched it since?*

Extracted from the [boat-agent](https://github.com/SuperInstance/boat-agent)
flight recorder and generalized into a standalone crate. The marine
black box is one instance; this is the reusable mechanism.

## What it gives you

```rust
use provenance_log::ProvenanceLog;

let mut log = ProvenanceLog::open("audit.log")?;
log.append(&serde_json::json!({"action": "settings_changed", "by": "captain"}))?;

// later, the auditor:
let v = log.verify_range(0, 1000)?;
assert!(v.is_valid);   // false if ANY byte of history was modified
```

- **Tamper-evident:** each line is `prev_hash|curr_hash|json_data` —
  modifying any historical entry breaks every subsequent hash.
- **Resumable:** reopening adopts the last hash as chain head and the
  line count as sequence. Restarts don't fork the chain.
- **Generic:** entries are any `serde::Serialize` type. Your schema,
  our chain.
- **Honest about gaps:** a corrupted tail starts an explicit
  discontinuity — gaps are data, never silently forked.

## Use it for

- Flight recorders and safety audit trails (its origin)
- "Why did the system do that?" debugging for agentic systems
- Compliance-grade action logs (settings changes, approvals)
- Replay sources: the log *is* the event history

## Guarantees and non-guarantees

- ✅ Detects modification, deletion, reordering, truncation of any
  verified range.
- ✅ Survives restarts without chain forks.
- ❌ Not a consensus system (single writer).
- ❌ Not encryption — entries are plaintext JSON. Sign at a higher layer
  if you need non-repudiation.

## License

MIT OR Apache-2.0
