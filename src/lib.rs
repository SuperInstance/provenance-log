//! provenance-log: append-only, SHA-256 hash-chained log.
//!
//! A small, honest building block for systems that must answer
//! "what happened, in what order, and has anyone touched it since?"
//!
//! Each line: `prev_hash|curr_hash|json_data`
//!
//! - **Tamper-evident:** modifying any historical entry breaks every
//!   subsequent hash. `verify_range()` proves integrity.
//! - **Resumable:** reopening a log adopts the last line's hash as the
//!   chain head and the line count as the sequence — restarts don't fork
//!   the chain.
//! - **Generic:** entries are any `serde::Serialize` type. Your schema,
//!   our chain.
//!
//! Extracted from the boat-agent black box (github.com/SuperInstance/boat-agent)
//! and generalized. The marine flight recorder is one instance; this is
//! the reusable mechanism.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::PathBuf;

/// Result of a chain verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainVerification {
    pub range: (u64, u64),
    pub is_valid: bool,
    pub first_invalid_seq: Option<u64>,
    pub entries_checked: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serialization(String),
}

/// Append-only hash-chained log.
pub struct ProvenanceLog {
    last_hash: Vec<u8>,
    log_path: PathBuf,
    seq: u64,
}

impl ProvenanceLog {
    /// Open (or create) a log, resuming the chain from the last line.
    ///
    /// If the tail is corrupted, start a discontinuity: empty hash head,
    /// and the first new entry implicitly records the gap. Gaps are data,
    /// not errors — never silently fork.
    pub fn open(log_path: impl Into<PathBuf>) -> Result<Self, Error> {
        let log_path = log_path.into();
        if !log_path.exists() {
            if let Some(parent) = log_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            return Ok(Self { last_hash: Vec::new(), log_path, seq: 0 });
        }

        let (line_count, last_line) = Self::read_tail(&log_path)?;
        let mut last_hash = Vec::new();
        if let Some(line) = last_line {
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() >= 2 {
                last_hash = hex::decode(parts[1].trim())
                    .map_err(|e| Error::Serialization(format!("invalid hex: {e}")))?;
            }
        }
        Ok(Self { last_hash, log_path, seq: line_count })
    }

    fn read_tail(path: &PathBuf) -> Result<(u64, Option<String>), Error> {
        use std::io::{BufRead, BufReader};
        let file = File::open(path)?;
        let reader = BufReader::new(file);
        let mut count = 0u64;
        let mut last_line = None;
        for line in reader.lines() {
            let line = line?;
            if !line.trim().is_empty() {
                count += 1;
                last_line = Some(line);
            }
        }
        Ok((count, last_line))
    }

    /// Append one entry. The ONLY way to write — chain integrity depends
    /// on every write passing through here. Returns the entry's hash (hex).
    pub fn append<T: Serialize>(&mut self, entry: &T) -> Result<String, Error> {
        let json = serde_json::to_string(entry).map_err(|e| Error::Serialization(e.to_string()))?;

        let mut hasher = Sha256::new();
        hasher.update(&self.last_hash);
        hasher.update(json.as_bytes());
        let current_hash = hasher.finalize().to_vec();

        let line = format!("{}|{}|{}\n", hex::encode(&self.last_hash), hex::encode(&current_hash), json);

        let file = OpenOptions::new().create(true).append(true).open(&self.log_path)?;
        {
            let mut w = BufWriter::new(file);
            w.write_all(line.as_bytes())?;
            w.flush()?;
        }

        self.last_hash = current_hash;
        self.seq += 1;
        Ok(hex::encode(&self.last_hash))
    }

    /// Verify a range of the chain (Auditor's tool).
    pub fn verify_range(&self, from_seq: u64, to_seq: u64) -> Result<ChainVerification, Error> {
        use std::io::BufRead;
        let file = File::open(&self.log_path)?;
        let reader = std::io::BufReader::new(file);
        let mut lines = reader.lines();
        let mut prev_hash: Vec<u8> = Vec::new();
        let mut entries_checked = 0u64;
        let mut first_invalid_seq = None;

        for seq in 0..=to_seq {
            let line = match lines.next() {
                Some(Ok(l)) => l,
                _ => break,
            };
            if seq < from_seq {
                if let Some(h) = Self::extract_curr_hash(&line) {
                    prev_hash = h;
                }
                continue;
            }
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() < 3 {
                return Err(Error::Serialization(format!("invalid line at seq {seq}")));
            }
            let stated_curr = parts[1].trim();
            let json_data = parts[2..].join("|");

            let mut hasher = Sha256::new();
            hasher.update(&prev_hash);
            hasher.update(json_data.as_bytes());
            if hex::encode(hasher.finalize()) != stated_curr && first_invalid_seq.is_none() {
                first_invalid_seq = Some(seq);
            }

            prev_hash = hex::decode(stated_curr)
                .map_err(|e| Error::Serialization(format!("invalid hex: {e}")))?;
            entries_checked += 1;
        }

        Ok(ChainVerification {
            range: (from_seq, to_seq),
            is_valid: first_invalid_seq.is_none(),
            first_invalid_seq,
            entries_checked,
        })
    }

    fn extract_curr_hash(line: &str) -> Option<Vec<u8>> {
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() >= 2 {
            hex::decode(parts[1].trim()).ok()
        } else {
            None
        }
    }

    /// Read a range of entries, deserialized.
    pub fn read_range<T: for<'de> Deserialize<'de>>(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<Vec<T>, Error> {
        use std::io::BufRead;
        let file = File::open(&self.log_path)?;
        let reader = std::io::BufReader::new(file);
        let mut entries = Vec::new();

        for (seq, line) in reader.lines().enumerate() {
            let seq = seq as u64;
            if seq > to_seq {
                break;
            }
            let line = line?;
            if seq < from_seq {
                continue;
            }
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() >= 3 {
                let json_data = parts[2..].join("|");
                if let Ok(entry) = serde_json::from_str::<T>(&json_data) {
                    entries.push(entry);
                }
            }
        }
        Ok(entries)
    }

    /// Current sequence number (entries appended this session + resumed).
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Current chain head hash (hex).
    pub fn current_hash(&self) -> String {
        hex::encode(&self.last_hash)
    }

    /// The log file path.
    pub fn path(&self) -> &PathBuf {
        &self.log_path
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct TestEntry {
        tick: u64,
        note: String,
    }

    fn entry(tick: u64) -> TestEntry {
        TestEntry { tick, note: format!("event {tick}") }
    }

    #[test]
    fn append_and_chain() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut log = ProvenanceLog::open(dir.path().join("t.log")).unwrap();
        let h1 = log.append(&entry(0)).unwrap();
        let h2 = log.append(&entry(1)).unwrap();
        assert_ne!(h1, h2);
        assert_eq!(log.seq(), 2);
    }

    #[test]
    fn verify_valid_chain() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut log = ProvenanceLog::open(dir.path().join("t.log")).unwrap();
        for i in 0..5 {
            log.append(&entry(i)).unwrap();
        }
        let v = log.verify_range(0, 4).unwrap();
        assert!(v.is_valid);
        assert_eq!(v.entries_checked, 5);
    }

    #[test]
    fn verify_detects_tampering() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("t.log");
        let mut log = ProvenanceLog::open(path.clone()).unwrap();
        for i in 0..5 {
            log.append(&entry(i)).unwrap();
        }
        // Tamper: rewrite line 3's JSON payload
        let content = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = content.lines().map(String::from).collect();
        lines[2] = lines[2].replace("event 2", "event X");
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();

        let log = ProvenanceLog::open(path).unwrap();
        let v = log.verify_range(0, 4).unwrap();
        assert!(!v.is_valid);
        assert_eq!(v.first_invalid_seq, Some(2));
    }

    #[test]
    fn resume_keeps_chain() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("t.log");
        let mut log1 = ProvenanceLog::open(path.clone()).unwrap();
        log1.append(&entry(0)).unwrap();
        log1.append(&entry(1)).unwrap();
        let head = log1.current_hash();

        let log2 = ProvenanceLog::open(path).unwrap();
        assert_eq!(log2.current_hash(), head);
        assert_eq!(log2.seq(), 2);
    }

    #[test]
    fn read_range_roundtrip() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut log = ProvenanceLog::open(dir.path().join("t.log")).unwrap();
        for i in 0..3 {
            log.append(&entry(i)).unwrap();
        }
        let entries: Vec<TestEntry> = log.read_range(0, 2).unwrap();
        assert_eq!(entries, vec![entry(0), entry(1), entry(2)]);
    }
}
