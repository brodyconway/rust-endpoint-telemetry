use protocol::{EventPayload, TelemetryEvent};
use serde_json::{json, Value};

pub fn event_type(payload: &EventPayload) -> &'static str {
    match payload {
        EventPayload::ProcessExec { .. } => "process_exec",
        EventPayload::ProcessExit { .. } => "process_exit",
        EventPayload::FileOpen { .. } => "file_open",
        EventPayload::NetworkConnect { .. } => "network_connect",
    }
}

pub fn field_value(event: &TelemetryEvent, field: &str) -> Option<Value> {
    if let Some(value) = payload_field(&event.payload, field) {
        return Some(value);
    }
    match field {
        "executable" => Some(Value::String(event.executable.clone())),
        "pid" => Some(json!(event.pid)),
        "ppid" => Some(json!(event.ppid)),
        "uid" => Some(json!(event.uid)),
        "hostname" => Some(Value::String(event.hostname.clone())),
        "event_type" => Some(Value::String(event_type(&event.payload).to_string())),
        _ => None,
    }
}

fn payload_field(payload: &EventPayload, field: &str) -> Option<Value> {
    match (payload, field) {
        (EventPayload::ProcessExec { executable, .. }, "executable") => {
            Some(Value::String(executable.clone()))
        }
        (EventPayload::ProcessExec { command_line, .. }, "command_line") => {
            Some(json!(command_line))
        }
        (EventPayload::ProcessExit { exit_code }, "exit_code") => Some(json!(exit_code)),
        (EventPayload::FileOpen { path, .. }, "path") => Some(Value::String(path.clone())),
        (EventPayload::FileOpen { flags, .. }, "flags") => Some(json!(flags)),
        (EventPayload::NetworkConnect { destination_ip, .. }, "destination_ip") => {
            Some(Value::String(destination_ip.to_string()))
        }
        (
            EventPayload::NetworkConnect {
                destination_port, ..
            },
            "destination_port",
        ) => Some(json!(destination_port)),
        (EventPayload::NetworkConnect { protocol, .. }, "protocol") => Some(json!(protocol)),
        _ => None,
    }
}
