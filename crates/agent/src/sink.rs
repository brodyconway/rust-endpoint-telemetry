use protocol::TelemetryEvent;

pub trait Sink {
    fn write_batch(&mut self, events: &[TelemetryEvent]);
}

pub struct StdoutSink;

impl Sink for StdoutSink {
    fn write_batch(&mut self, events: &[TelemetryEvent]) {
        let line = serde_json::to_string(events).expect("serialize batch");
        println!("{line}");
    }
}
