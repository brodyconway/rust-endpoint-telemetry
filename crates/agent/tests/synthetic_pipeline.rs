use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent::collector::{Collector, SyntheticCollector};
use agent::pipeline;
use agent::sink::Sink;
use protocol::{EventPayload, TelemetryEvent, SCHEMA_VERSION};
use uuid::Uuid;

#[derive(Clone, Default)]
struct RecordingSink {
    batches: Arc<Mutex<Vec<Vec<TelemetryEvent>>>>,
}

impl Sink for RecordingSink {
    fn write_batch(&mut self, events: &[TelemetryEvent]) {
        self.batches.lock().unwrap().push(events.to_vec());
    }
}

#[tokio::test]
async fn generates_ten_thousand_events_without_sequence_gaps() {
    let mut sink = RecordingSink::default();
    let collector = Collector::Synthetic(SyntheticCollector::new(Some(10_000), Uuid::new_v4()));

    pipeline::run(collector, &mut sink).await;

    let batches = sink.batches.lock().unwrap();
    let events: Vec<&TelemetryEvent> = batches.iter().flatten().collect();

    assert_eq!(events.len(), 10_000, "expected exactly 10000 events");

    for batch in batches.iter() {
        assert!(!batch.is_empty(), "empty batch flushed");
        assert!(batch.len() <= 100, "batch exceeded max size: {}", batch.len());
    }

    for (index, event) in events.iter().enumerate() {
        assert_eq!(
            event.sequence_number, index as u64,
            "sequence gap at index {index}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn flushes_partial_batch_after_one_second() {
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    let mut sink = RecordingSink::default();
    let batches = sink.batches.clone();

    let handle = tokio::spawn(async move { agent::batcher::run(rx, &mut sink).await });

    for sequence_number in 0..3 {
        tx.send(sample_event(sequence_number)).await.unwrap();
    }

    tokio::time::sleep(Duration::from_millis(1_100)).await;

    {
        let batches = batches.lock().unwrap();
        assert_eq!(batches.len(), 1, "timer should flush exactly one batch");
        assert_eq!(batches[0].len(), 3, "partial batch should hold all 3 events");
    }

    drop(tx);
    handle.await.unwrap();
}

fn sample_event(sequence_number: u64) -> TelemetryEvent {
    TelemetryEvent {
        schema_version: SCHEMA_VERSION,
        event_id: Uuid::nil(),
        agent_id: Uuid::nil(),
        sequence_number,
        observed_at: 0,
        hostname: "test-host".to_string(),
        boot_id: Uuid::nil(),
        pid: 1,
        ppid: 0,
        uid: 0,
        process_start_time: 0,
        executable: "/usr/bin/test".to_string(),
        payload: EventPayload::ProcessExit { exit_code: 0 },
    }
}
