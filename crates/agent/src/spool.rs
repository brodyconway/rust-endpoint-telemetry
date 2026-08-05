use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const REJECTED_SUBDIR: &str = "rejected";
const TMP_SUFFIX: &str = "tmp";
const BATCH_EXTENSION: &str = "json";

pub struct Spool {
    dir: PathBuf,
    rejected_dir: PathBuf,
    next_id: AtomicU64,
    max_batches: usize,
}

pub struct SpoolEntry {
    path: PathBuf,
}

impl Spool {
    pub fn open(dir: &Path, max_batches: usize) -> io::Result<Self> {
        let rejected_dir = dir.join(REJECTED_SUBDIR);
        fs::create_dir_all(dir)?;
        fs::create_dir_all(&rejected_dir)?;

        let next_id = batch_files(dir)?
            .iter()
            .filter_map(|path| path.file_stem())
            .filter_map(|stem| stem.to_str())
            .filter_map(|stem| stem.parse::<u64>().ok())
            .max()
            .map(|max| max + 1)
            .unwrap_or(0);

        Ok(Self {
            dir: dir.to_path_buf(),
            rejected_dir,
            next_id: AtomicU64::new(next_id),
            max_batches,
        })
    }

    pub fn write(&self, bytes: &[u8]) -> io::Result<()> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let name = format!("{id:020}.{BATCH_EXTENSION}");
        let tmp = self.dir.join(format!("{name}.{TMP_SUFFIX}"));
        let final_path = self.dir.join(&name);

        let mut file = File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);

        fs::rename(&tmp, &final_path)?;
        File::open(&self.dir)?.sync_all()?;

        self.enforce_cap()?;
        Ok(())
    }

    pub fn oldest(&self) -> io::Result<Option<SpoolEntry>> {
        let mut files = batch_files(&self.dir)?;
        files.sort();
        Ok(files.into_iter().next().map(|path| SpoolEntry { path }))
    }

    pub fn remove(&self, entry: SpoolEntry) -> io::Result<()> {
        fs::remove_file(entry.path)
    }

    pub fn reject(&self, entry: SpoolEntry) -> io::Result<()> {
        let name = entry
            .path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "entry has no file name"))?;
        fs::rename(&entry.path, self.rejected_dir.join(name))
    }

    pub fn len(&self) -> io::Result<usize> {
        Ok(batch_files(&self.dir)?.len())
    }

    pub fn is_empty(&self) -> io::Result<bool> {
        Ok(self.len()? == 0)
    }

    pub fn rejected_len(&self) -> io::Result<usize> {
        Ok(batch_files(&self.rejected_dir)?.len())
    }

    fn enforce_cap(&self) -> io::Result<()> {
        if self.max_batches == 0 {
            return Ok(());
        }
        let mut files = batch_files(&self.dir)?;
        if files.len() <= self.max_batches {
            return Ok(());
        }
        files.sort();
        let excess = files.len() - self.max_batches;
        for path in files.into_iter().take(excess) {
            fs::remove_file(path)?;
        }
        Ok(())
    }
}

impl SpoolEntry {
    pub fn read(&self) -> io::Result<Vec<u8>> {
        fs::read(&self.path)
    }
}

fn batch_files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().and_then(|ext| ext.to_str()) == Some(BATCH_EXTENSION) {
            files.push(path);
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn writes_and_reads_back_oldest_first() {
        let dir = tempdir().unwrap();
        let spool = Spool::open(dir.path(), 100).unwrap();
        spool.write(b"first").unwrap();
        spool.write(b"second").unwrap();

        let first = spool.oldest().unwrap().unwrap();
        assert_eq!(first.read().unwrap(), b"first");
        spool.remove(first).unwrap();

        let second = spool.oldest().unwrap().unwrap();
        assert_eq!(second.read().unwrap(), b"second");
        spool.remove(second).unwrap();

        assert!(spool.oldest().unwrap().is_none());
    }

    #[test]
    fn ring_buffer_drops_oldest_when_over_cap() {
        let dir = tempdir().unwrap();
        let spool = Spool::open(dir.path(), 2).unwrap();
        spool.write(b"a").unwrap();
        spool.write(b"b").unwrap();
        spool.write(b"c").unwrap();

        assert_eq!(spool.len().unwrap(), 2);
        let oldest = spool.oldest().unwrap().unwrap();
        assert_eq!(oldest.read().unwrap(), b"b");
    }

    #[test]
    fn reopen_continues_id_past_existing_files() {
        let dir = tempdir().unwrap();
        {
            let spool = Spool::open(dir.path(), 100).unwrap();
            spool.write(b"old").unwrap();
        }
        let spool = Spool::open(dir.path(), 100).unwrap();
        spool.write(b"new").unwrap();

        assert_eq!(spool.len().unwrap(), 2);
        let oldest = spool.oldest().unwrap().unwrap();
        assert_eq!(oldest.read().unwrap(), b"old");
    }

    #[test]
    fn reject_moves_entry_out_of_main_queue() {
        let dir = tempdir().unwrap();
        let spool = Spool::open(dir.path(), 100).unwrap();
        spool.write(b"poison").unwrap();

        let entry = spool.oldest().unwrap().unwrap();
        spool.reject(entry).unwrap();

        assert!(spool.oldest().unwrap().is_none());
        assert_eq!(spool.rejected_len().unwrap(), 1);
    }
}
