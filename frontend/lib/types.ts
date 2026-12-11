export type Packet = {
  id: number; session_id: string; timestamp: string; length_bytes: number;
  src_ip: string | null; dst_ip: string | null; src_mac: string | null; dst_mac: string | null;
  src_port: number | null; dst_port: number | null; protocol: string; direction: string;
  [key: string]: string | number | null;
};
export type Endpoint = { ip: string; mac: string | null; sent_bytes: number; received_bytes: number; packets: number; last_seen: string; is_local: boolean };
export type Alert = { id: string; title: string; severity: string; created_at: string; acknowledged_at: string | null; evidence: Record<string, string | number>; session_id: string };
export type Session = { id: string; mode: string; state: string; interface_id: string; start_at: string; end_at: string | null; total_packets: number; total_bytes: number; app_drops: number; parse_errors: number; error: string | null; retention_enabled: boolean; metadata_limit_reached?: boolean; endpoint_limit_reached?: boolean; filter_preset: string };
export type Bucket = { timestamp: string; packets: number; inbound_bytes: number; outbound_bytes: number; other_bytes: number };
export type Snapshot = { session: Session | null; summary: {total_packets?: number; total_bytes?: number; packets_per_second?: number; traffic_bps?: number; active_endpoints?: number; protocol_counts?: Record<string, number>; app_drops?: number}; timeseries: Bucket[]; endpoints: Endpoint[]; alerts: Alert[]; packets: Packet[] };
export type Interface = {id: string; name: string; description: string; addresses: string[]; is_up: boolean | null};
export type Settings = {retention_days: number; max_capture_seconds: number; packet_buffer_limit: number; traffic_threshold_bps: number; packet_threshold_pps: number; alert_duration_seconds: number; alert_cooldown_seconds: number; local_subnet: string; approved_targets: string[]; approved_dns_names: string[]; store_packet_metadata: boolean};
