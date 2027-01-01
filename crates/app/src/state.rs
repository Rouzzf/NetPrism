use crate::charts::TrafficHistory;
use crate::clash_api::{
    ActiveConnection, ConnectionsSnapshot, ExitIpInfo, FullExitReport, SpeedTestResult,
    SplitRouteTargetResult, check_exit_ip, close_connection, fetch_connections,
    fetch_proxy_group_now, format_compact_rate, run_full_exit_report,
    run_proxy_speed_test, run_split_route_matrix, select_proxy_group_member, test_proxy_delay,
    test_proxy_unified_delay,
};
use crate::components::TextField;
use crate::menubar::{MenuBarAction, MenuBarController};
use crate::theme;
use anyhow::Result;
use gpui::{AppContext, ClipboardItem, Context, Entity, Focusable, Pixels, Point, Window};
use netprism_core::{
    AccentColor, AppConfig, AppLocale, AppMatcher, AppRule, BreakpointRule, CronScript,
    DnsStrategy, HostEntry, InboundMode, PolicyGroup, PolicyGroupKind, ProfileStore, ProxyMode,
    ProxyNode, ProxyProtocol, RewriteRule, RouteRule, RuleEvalResult, RuleKind, RulePresetProfile,
    SingBoxCompiler, SubscriptionSource, SurgeModule, ThemePreset, UiFontStyle,
    apply_subscription_pipeline, default_sidebar_items, evaluate_route, export_surge_conf,
    format_node_uri, infer_node_line_tags, infer_node_region, is_info_dummy_node,
    is_node_compilable, is_node_structurally_compilable, normalize_subscription_input,
    parse_sgmodule, parse_subscription_bundle, strip_ansi_codes,
};
use netprism_daemon::{
    DaemonClient, DaemonRequest, DaemonResponse, RawCapturedPacket, SingBoxSupervisor, decode_hex,
};
use netprism_mitm::{
    BreakpointAction, BreakpointHub, CaAuthority, CaptureProtocol, CaptureStore, CapturedExchange,
    CidrCalcResult, DiffLine, DnsCaptureHandle, DnsLabReport, FetchedSubscription,
    HttpBenchReport, HttpWaterfallReport, LanHostInfo, LocalServerHandle, LocalServerMode, LogHub,
    LogLevel, MitmServerConfig, MitmServerHandle, MtrReport, NodeIpIntel, PacketRecord, PacketStore,
    PendingBreakpoint, PonteConfig, PonteHandle, PortForwardManager, PortForwardStatus,
    PortScanResult, RawSocketResult, RdapResult, RepeaterRequest, RepeaterResponse,
    SseClientHandle, SseEvent, TlsInspectResult, UnlockReport, WebhookHit, WsClientHandle,
    WsClientMessage, apply_profile_override_script, build_synthetic_packet, calculate_cidr,
    check_ip_in_cidr, compute_line_diff, connect_sse_client, connect_ws_client, decode_transform,
    discover_lan_hosts, dissect_raw_packet, enrich_packet_attribution, export_har,
    fetch_subscription_full, fetch_subscription_url, format_curl, import_har,
    inspect_http_waterfall, inspect_tls_endpoint, lookup_rdap, probe_exit_ip_intel,
    probe_service_unlocks, probe_service_unlocks_via_socks5, raw_socket_exchange, replay_exchange,
    run_dns_lab, run_http_benchmark,
    run_mtr_and_ping, run_surge_js_cron, scan_tcp_ports, send_repeater_request, send_wake_on_lan,
    start_dns_capture_server, start_local_http_server, start_mitm_server, start_ponte_server,
    sync_github_rulesets,
};
use netprism_platform::{
    ConflictCheckItem, LanDevice, ListeningPort, NetInterfaceInfo, RunningApp,
    active_proxy_service_name, apply_system_proxy_with_bypass, ca_install_command_preview,
    default_data_dir, detect_active_system_proxy, detect_lan_ipv4, extract_app_icon_png,
    get_routing_table_summary, install_ca_cert_interactive, install_daemon_interactive,
    is_ca_trusted, is_daemon_installed, is_ip_forwarding_enabled, is_launch_at_login_enabled,
    is_system_proxy_enabled_for, kill_process_by_pid, list_lan_devices, list_listening_ports,
    list_network_interfaces, list_running_apps, locate_sing_box, locate_wallpapers_dir,
    open_in_default_editor, pick_directory_native, pick_image_file_native, pick_text_file_native,
    reveal_in_file_manager, run_network_diagnostics, run_traceroute, run_tun_conflict_audit,
    set_gateway_mode_interactive, set_launch_at_login,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Overview,
    ExitLab,
    Activity,
    Nodes,
    Apps,
    Rules,
    Modules,
    Capture,
    Toolkit,
    Logs,
    DnsSettings,
    Appearance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolkitSubTab {
    Hub,
    Radar,
    DnsTls,
    ScanPath,
    SocketFwd,
    DecoderDiff,
    MtrPing,
    HttpBench,
    WsSse,
    LocalSrv,
    CidrRdap,
    LanWol,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureSubTab {
    Packets,
    Flows,
    Repeater,
    Breakpoints,
    Rewrites,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureInspectorTab {
    Summary,
    ParamsCookies,
    ReqHeaders,
    RespHeaders,
    Body,
    WsFrames,
    Hex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivitySubTab {
    Active,
    History,
    Analytics,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleSourceFilter {
    All,
    Custom,
    Subscription,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastLevel {
    Info,
    Success,
    Warn,
    Error,
}

#[derive(Debug, Clone)]
pub struct ToastMessage {
    pub id: u64,
    pub level: ToastLevel,
    pub text: String,
    pub created_at: Instant,
}

#[derive(Debug, Clone)]
pub struct ClosedConnection {
    pub conn: ActiveConnection,
    pub closed_at: String,
}

#[derive(Debug, Clone)]
pub struct SelfCheckItem {
    pub label: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureSortColumn {
    Id,
    Method,
    Status,
    Host,
    Process,
    Size,
    Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureProtocolFilter {
    All,
    Http,
    WebSocket,
    Tcp,
    Udp,
    Dns,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeSortMode {
    Default,
    LatencyAsc,
    NameAsc,
}

impl NodeSortMode {
    pub fn label(&self) -> &'static str {
        match self {
            NodeSortMode::Default => crate::i18n::t("默认顺序"),
            NodeSortMode::LatencyAsc => crate::i18n::t("按延迟"),
            NodeSortMode::NameAsc => crate::i18n::t("按名称"),
        }
    }

    pub fn next(&self) -> Self {
        match self {
            NodeSortMode::Default => NodeSortMode::LatencyAsc,
            NodeSortMode::LatencyAsc => NodeSortMode::NameAsc,
            NodeSortMode::NameAsc => NodeSortMode::Default,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureBodyMode {
    Response,
    Request,
    RawHttp,
    Sse,
    Protobuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivitySortCol {
    BytesDesc,
    UpDesc,
    DownDesc,
    HostAsc,
    ProcessAsc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityProtoFilter {
    All,
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveModal {
    EditRouteRule(Option<String>),
    EditRewriteRule(Option<String>),
    EditProxyNode(Option<String>),
    EditPolicyGroup(Option<String>),
    AddBreakpointRule,
    AddModule,
    ImportSgModule,
    AddCronScript,
    AttachExtraMatcher(String),
    EditSubscription(String),
    ViewEditSubscriptionFile(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickerTarget {
    DefaultOutbound,
    AppRule(String),
    RouteRule(String),
    NewRuleTarget,
    PolicyGroup(String),
}

#[derive(Debug, Clone)]
pub enum ContextMenuTarget {
    CaptureFlow(CapturedExchange),
    ActiveConn(ActiveConnection),
    PacketRecord(PacketRecord),
    ProxyNode(ProxyNode),
}

#[derive(Debug, Clone)]
pub struct ContextMenuState {
    pub position: Point<Pixels>,
    pub target: ContextMenuTarget,
}

pub struct NetPrismApp {
    pub active_tab: ActiveTab,
    pub toolkit_sub_tab: ToolkitSubTab,
    pub capture_sub_tab: CaptureSubTab,
    pub capture_inspector_tab: CaptureInspectorTab,
    pub capture_body_mode: CaptureBodyMode,
    pub capture_proto_filter: CaptureProtocolFilter,
    pub follow_stream_packet_id: Option<u64>,
    pub show_command_palette: bool,
    pub cmd_palette_input: Entity<TextField>,
    // Swiss Army Knife Toolkit state
    pub listening_ports: Vec<ListeningPort>,
    pub net_interfaces: Vec<NetInterfaceInfo>,
    pub routing_table: String,
    pub conflict_checks: Vec<ConflictCheckItem>,
    pub radar_slot: Arc<RwLock<Option<(Vec<ListeningPort>, Vec<NetInterfaceInfo>, String, Vec<ConflictCheckItem>)>>>,
    pub radar_loading: bool,
    pub dns_lab_domain_input: Entity<TextField>,
    pub dns_lab_type: String,
    pub dns_lab_report: Option<DnsLabReport>,
    pub dns_lab_running: bool,
    pub dns_lab_slot: Arc<RwLock<Option<DnsLabReport>>>,
    pub tls_host_input: Entity<TextField>,
    pub tls_result: Option<std::result::Result<TlsInspectResult, String>>,
    pub tls_running: bool,
    pub tls_slot: Arc<RwLock<Option<std::result::Result<TlsInspectResult, String>>>>,
    pub scan_host_input: Entity<TextField>,
    pub scan_ports_input: Entity<TextField>,
    pub scan_results: Vec<PortScanResult>,
    pub scan_running: bool,
    pub scan_slot: Arc<RwLock<Option<Vec<PortScanResult>>>>,
    pub trace_host_input: Entity<TextField>,
    pub trace_output: String,
    pub trace_running: bool,
    pub trace_slot: Arc<RwLock<Option<String>>>,
    pub sock_proto: String,
    pub sock_host_input: Entity<TextField>,
    pub sock_port_input: Entity<TextField>,
    pub sock_payload_input: Entity<TextField>,
    pub sock_hex_mode: bool,
    pub sock_output: String,
    pub sock_running: bool,
    pub sock_slot: Arc<RwLock<Option<std::result::Result<RawSocketResult, String>>>>,
    pub fwd_local_input: Entity<TextField>,
    pub fwd_remote_input: Entity<TextField>,
    pub fwd_via_proxy: bool,
    pub port_forward_mgr: Arc<PortForwardManager>,
    pub active_forwards: Vec<PortForwardStatus>,
    pub decoder_input: Entity<TextField>,
    pub decoder_output: String,
    pub decoder_mode: String,
    pub diff_left_input: Entity<TextField>,
    pub diff_right_input: Entity<TextField>,
    pub diff_lines: Vec<DiffLine>,
    // Burp-style Repeater state
    pub rep_method: String,
    pub rep_url_input: Entity<TextField>,
    pub rep_headers_input: Entity<TextField>,
    pub rep_body_input: Entity<TextField>,
    pub rep_via_proxy: bool,
    pub rep_running: bool,
    pub rep_response: Option<std::result::Result<RepeaterResponse, String>>,
    pub rep_prev_body: Option<String>,
    pub rep_diff_mode: bool,
    pub rep_slot: Arc<RwLock<Option<std::result::Result<RepeaterResponse, String>>>>,
    // Zero-Friction TUN & Chaos inputs
    pub tun_exclude_input: Entity<TextField>,
    pub tun_bypass_ports_input: Entity<TextField>,
    pub chaos_host_input: Entity<TextField>,
    pub chaos_delay_input: Entity<TextField>,
    pub chaos_bw_input: Entity<TextField>,
    pub chaos_drop_input: Entity<TextField>,
    pub lan_ip: Option<String>,
    pub lan_devices: Vec<LanDevice>,
    pub gateway_enabled: bool,
    pub ponte_handle: Option<PonteHandle>,
    pub sgmodule_fetch_result: Arc<RwLock<Option<Result<SurgeModule, String>>>>,
    pub fetching_sgmodule: bool,
    pub cron_result_slot: Arc<RwLock<Vec<(String, String, String)>>>,
    pub profile_store: ProfileStore,
    pub show_profile_menu: bool,
    pub active_picker: Option<PickerTarget>,
    pub active_modal: Option<ActiveModal>,
    pub context_menu: Option<ContextMenuState>,
    pub config: AppConfig,
    pub shared_route_config: Arc<RwLock<AppConfig>>,
    pub running_apps: Vec<RunningApp>,
    pub wallpapers_dir: Option<PathBuf>,
    pub app_icon_cache: HashMap<String, PathBuf>,
    pub data_dir: PathBuf,
    pub singbox_path: Option<PathBuf>,
    pub compiled_json: String,
    pub status_banner: String,
    pub show_config_preview: bool,
    pub selected_capture_id: Option<u64>,
    pub selected_app_rule_id: Option<String>,
    pub capture_split_ratio: f32,
    pub dragging_capture_split: bool,
    pub capture_sort_col: CaptureSortColumn,
    pub capture_sort_asc: bool,
    pub rule_eval_result: Option<RuleEvalResult>,
    pub ca: Option<Arc<CaAuthority>>,
    pub ca_error: Option<String>,
    pub ca_trusted: bool,
    pub daemon_installed: bool,
    pub system_proxy_applied: bool,
    pub launch_at_login: bool,
    pub live_group_now: HashMap<String, String>,
    pub group_now_slot: Arc<RwLock<Option<HashMap<String, String>>>>,
    pub exit_ip_info: Option<ExitIpInfo>,
    pub checking_exit_ip: bool,
    pub exit_ip_slot: Arc<RwLock<Option<ExitIpInfo>>>,
    pub full_exit_report: Option<FullExitReport>,
    pub full_exit_running: bool,
    pub full_exit_slot: Arc<RwLock<Option<FullExitReport>>>,
    pub split_matrix_results: Vec<SplitRouteTargetResult>,
    pub split_matrix_running: bool,
    pub split_matrix_slot: Arc<RwLock<Option<Vec<SplitRouteTargetResult>>>>,
    pub speed_test_result: Option<SpeedTestResult>,
    pub speed_test_running: bool,
    pub speed_test_slot: Arc<RwLock<Option<SpeedTestResult>>>,
    pub latency_test_ids: Vec<String>,
    pub latency_skipped_count: usize,
    pub pending_exit_recheck_at: Option<Instant>,
    pub activity_sort: ActivitySortCol,
    pub activity_proto_filter: ActivityProtoFilter,
    pub activity_sub_tab: ActivitySubTab,
    pub closed_connections: std::collections::VecDeque<ClosedConnection>,
    pub analytics_conn_bytes: HashMap<String, (u64, u64)>,
    pub traffic_by_process: HashMap<String, (u64, u64, u64)>,
    pub traffic_by_host: HashMap<String, (u64, u64, u64)>,
    pub traffic_by_outbound: HashMap<String, (u64, u64, u64)>,
    pub rule_hit_counts: HashMap<String, u64>,
    pub toasts: Vec<ToastMessage>,
    pub next_toast_id: u64,
    pub cmd_palette_selected: usize,
    pub rule_source_filter: RuleSourceFilter,
    pub rule_note_input: Entity<TextField>,
    pub node_detour_input: Entity<TextField>,
    pub node_reality_pk_input: Entity<TextField>,
    pub node_reality_sid_input: Entity<TextField>,
    pub node_ws_host_input: Entity<TextField>,
    pub node_grpc_svc_input: Entity<TextField>,
    pub node_alpn_input: Entity<TextField>,
    pub node_obfs_input: Entity<TextField>,
    pub node_obfs_pw_input: Entity<TextField>,
    pub node_wg_addr_input: Entity<TextField>,
    pub node_wg_peer_pk_input: Entity<TextField>,
    pub node_ssh_key_input: Entity<TextField>,
    pub sub_include_input: Entity<TextField>,
    pub sub_exclude_input: Entity<TextField>,
    pub sub_edit_name_input: Entity<TextField>,
    pub sub_edit_url_input: Entity<TextField>,
    pub sub_edit_interval_input: Entity<TextField>,
    pub sub_raw_editor_input: Entity<TextField>,
    pub sub_raw_preview_text: String,
    pub sub_raw_file_path: String,
    pub sub_raw_truncated_notice: Option<String>,
    pub show_rule_quick_presets: bool,
    pub sub_filter_include: String,
    pub sub_filter_exclude: String,
    pub unlock_report: Option<UnlockReport>,
    pub unlock_running: bool,
    pub unlock_slot: Arc<RwLock<Option<UnlockReport>>>,
    pub capture_tree_mode: bool,
    pub capture_tree_host: Option<String>,
    pub diff_base_capture: Option<CapturedExchange>,
    pub rw_req_hdr_input: Entity<TextField>,
    pub rw_resp_hdr_input: Entity<TextField>,
    pub rw_url_regex_input: Entity<TextField>,
    pub rw_url_redirect_input: Entity<TextField>,
    pub rw_map_local_file_input: Entity<TextField>,
    pub mtr_target_input: Entity<TextField>,
    pub mtr_port_input: Entity<TextField>,
    pub mtr_via_proxy: bool,
    pub mtr_running: bool,
    pub mtr_report: Option<MtrReport>,
    pub mtr_slot: Arc<RwLock<Option<MtrReport>>>,
    pub bench_url_input: Entity<TextField>,
    pub bench_conc_input: Entity<TextField>,
    pub bench_total_input: Entity<TextField>,
    pub bench_via_proxy: bool,
    pub waterfall_running: bool,
    pub waterfall_report: Option<std::result::Result<HttpWaterfallReport, String>>,
    pub waterfall_slot: Arc<RwLock<Option<std::result::Result<HttpWaterfallReport, String>>>>,
    pub bench_running: bool,
    pub bench_report: Option<std::result::Result<HttpBenchReport, String>>,
    pub bench_slot: Arc<RwLock<Option<std::result::Result<HttpBenchReport, String>>>>,
    pub ws_url_input: Entity<TextField>,
    pub ws_send_input: Entity<TextField>,
    pub ws_via_proxy: bool,
    pub ws_connecting: bool,
    pub ws_connect_slot: Arc<RwLock<Option<std::result::Result<WsClientHandle, String>>>>,
    pub ws_handle: Option<WsClientHandle>,
    pub ws_messages: Arc<RwLock<Vec<WsClientMessage>>>,
    pub sse_connecting: bool,
    pub sse_connect_slot: Arc<RwLock<Option<std::result::Result<SseClientHandle, String>>>>,
    pub sse_handle: Option<SseClientHandle>,
    pub sse_events: Arc<RwLock<Vec<SseEvent>>>,
    pub local_srv_port_input: Entity<TextField>,
    pub local_srv_dir_input: Entity<TextField>,
    pub local_srv_status_input: Entity<TextField>,
    pub local_srv_body_input: Entity<TextField>,
    pub local_srv_mode_static: bool,
    pub local_srv_handle: Option<LocalServerHandle>,
    pub local_srv_addr: Option<String>,
    pub webhook_hits: Arc<RwLock<Vec<WebhookHit>>>,
    pub cidr_input: Entity<TextField>,
    pub cidr_check_ip_input: Entity<TextField>,
    pub cidr_result: Option<std::result::Result<CidrCalcResult, String>>,
    pub cidr_contains_result: Option<String>,
    pub rdap_query_input: Entity<TextField>,
    pub rdap_running: bool,
    pub rdap_result: Option<std::result::Result<RdapResult, String>>,
    pub rdap_slot: Arc<RwLock<Option<std::result::Result<RdapResult, String>>>>,
    pub lan_hosts: Vec<LanHostInfo>,
    pub lan_scanning: bool,
    pub lan_scan_slot: Arc<RwLock<Option<Vec<LanHostInfo>>>>,
    pub wol_mac_input: Entity<TextField>,
    pub wol_bcast_input: Entity<TextField>,
    pub grp_include_input: Entity<TextField>,
    pub grp_exclude_input: Entity<TextField>,
    pub grp_interval_input: Entity<TextField>,
    pub grp_tolerance_input: Entity<TextField>,
    pub override_script_input: Entity<TextField>,
    pub override_last_error: Option<String>,
    pub capture_body_pretty: bool,
    pub capture_body_search_input: Entity<TextField>,
    pub proxy_started_at: Option<Instant>,
    pub proxy_op_gen: Arc<std::sync::atomic::AtomicU64>,
    pub confirm_reset_clean: bool,
    pub shutdown_done: bool,
    pub latency_done: Arc<std::sync::atomic::AtomicBool>,
    pub watchdog_slot: Arc<RwLock<Option<(bool, Option<String>)>>>,
    pub self_check_items: Vec<SelfCheckItem>,
    pub self_check_running: bool,
    pub self_check_slot: Arc<RwLock<Option<Vec<SelfCheckItem>>>>,
    pub cron_last_instant: HashMap<String, Instant>,
    pub egress_socks_enabled: Arc<std::sync::atomic::AtomicBool>,
    pub has_conn_baseline: bool,
    pub pending_sub_refresh_ids: std::collections::VecDeque<String>,
    pub menubar: Option<MenuBarController>,
    pub diag_host_input: Entity<TextField>,
    pub diag_output: String,
    pub diag_running: bool,
    pub diag_result_slot: Arc<RwLock<Option<String>>>,
    pub capture_store: Arc<RwLock<CaptureStore>>,
    pub packet_store: Arc<RwLock<PacketStore>>,
    pub selected_packet_id: Option<u64>,
    pub wireshark_filter_input: Entity<TextField>,
    pub wireshark_paused: bool,
    pub utun_sniffer_active: bool,
    pub utun_sniffer_iface: String,
    pub last_daemon_pkt_id: u64,
    pub daemon_pkt_slot: Arc<RwLock<Option<(bool, String, Vec<RawCapturedPacket>)>>>,
    pub last_conn_bytes: HashMap<String, (u64, u64)>,
    pub last_mirrored_capture_id: u64,
    pub log_hub: Arc<LogHub>,
    pub last_log_len: usize,
    pub log_level_filter: Option<LogLevel>,
    pub log_source_filter: Option<String>,
    pub rewrite_rules: Arc<RwLock<Vec<RewriteRule>>>,
    pub breakpoint_rules: Arc<RwLock<Vec<BreakpointRule>>>,
    pub breakpoint_hub: Arc<BreakpointHub>,
    pub pending_breakpoints: Vec<PendingBreakpoint>,
    pub mitm_handle: Option<MitmServerHandle>,
    pub dns_capture_handle: Option<DnsCaptureHandle>,
    pub supervisor: Arc<tokio::sync::Mutex<SingBoxSupervisor>>,
    pub tokio_rt: Arc<tokio::runtime::Runtime>,
    pub testing_latency: bool,
    pub latency_results: Arc<RwLock<HashMap<String, Option<u32>>>>,
    pub sub_fetch_result: Arc<RwLock<Option<(String, Result<FetchedSubscription, String>)>>>,
    pub fetching_sub: bool,
    pub sub_last_feedback: Option<(String, bool)>,
    pub node_search_input: Entity<TextField>,
    pub node_sort_mode: NodeSortMode,
    pub node_hide_timeout: bool,
    pub node_sub_filter: Option<String>,
    pub node_region_grouped: bool,
    pub collapsed_regions: std::collections::HashSet<String>,
    pub show_sub_import_bar: bool,
    pub ruleset_syncing: bool,
    pub ruleset_sync_slot: Arc<RwLock<Option<(usize, Vec<String>)>>>,
    pub ip_intel_running: bool,
    pub ip_intel_slot: Arc<RwLock<Option<(String, Result<NodeIpIntel, String>)>>>,
    pub collapsed_groups: std::collections::HashSet<String>,
    pub node_edit_proto: ProxyProtocol,
    pub node_edit_tls: bool,
    pub node_edit_skip_cert: bool,
    pub node_tag_input: Entity<TextField>,
    pub node_server_input: Entity<TextField>,
    pub node_port_input: Entity<TextField>,
    pub node_secret_input: Entity<TextField>,
    pub node_method_input: Entity<TextField>,
    pub node_sni_input: Entity<TextField>,
    pub node_ws_path_input: Entity<TextField>,
    pub grp_new_kind: PolicyGroupKind,
    pub grp_name_input: Entity<TextField>,
    pub grp_members_input: Entity<TextField>,
    pub rw_del_hdr_input: Entity<TextField>,
    pub port_mixed_input: Entity<TextField>,
    pub port_mitm_input: Entity<TextField>,
    pub port_egress_input: Entity<TextField>,
    pub port_clash_input: Entity<TextField>,
    pub sys_bypass_input: Entity<TextField>,
    pub last_capture_len: usize,
    pub last_mitm_bytes: u64,
    pub last_bp_count: usize,
    pub tick_counter: u64,
    pub proxy_runtime_msg: Arc<RwLock<Option<(String, bool)>>>,
    pub last_reloaded_json: String,
    pub os_action_result: Arc<RwLock<Option<(String, bool)>>>,

    // Surge Activity & Throughput Chart
    pub conn_snapshot_slot: Arc<RwLock<Option<ConnectionsSnapshot>>>,
    pub active_connections: Vec<ActiveConnection>,
    pub total_up_bytes: u64,
    pub total_down_bytes: u64,
    pub up_speed_bps: u64,
    pub down_speed_bps: u64,
    pub traffic_history: TrafficHistory,

    // Interactive form fields (with full CJK IME support)
    pub new_rule_kind: RuleKind,
    pub new_rule_target: String,
    pub new_bp_response: bool,
    pub new_profile_input: Entity<TextField>,
    pub picker_search_input: Entity<TextField>,
    pub activity_filter_input: Entity<TextField>,
    pub log_search_input: Entity<TextField>,
    pub app_search_input: Entity<TextField>,
    pub app_extra_matcher_input: Entity<TextField>,
    pub sub_url_input: Entity<TextField>,
    pub rule_test_input: Entity<TextField>,
    pub rule_pattern_input: Entity<TextField>,
    pub rule_search_input: Entity<TextField>,
    pub mod_name_input: Entity<TextField>,
    pub mod_domain_input: Entity<TextField>,
    pub sgmodule_input: Entity<TextField>,
    pub mitm_hostnames_input: Entity<TextField>,
    pub ponte_token_input: Entity<TextField>,
    pub cron_name_input: Entity<TextField>,
    pub cron_script_input: Entity<TextField>,
    pub capture_filter_input: Entity<TextField>,
    pub bp_host_input: Entity<TextField>,
    pub bp_path_input: Entity<TextField>,
    pub bp_override_body_input: Entity<TextField>,
    pub bp_req_path_input: Entity<TextField>,
    pub bp_req_header_input: Entity<TextField>,
    pub bp_req_body_input: Entity<TextField>,
    pub rw_name_input: Entity<TextField>,
    pub rw_host_input: Entity<TextField>,
    pub rw_path_input: Entity<TextField>,
    pub rw_body_input: Entity<TextField>,
    pub rw_map_remote_input: Entity<TextField>,
    pub rw_replace_from_input: Entity<TextField>,
    pub rw_replace_to_input: Entity<TextField>,
    pub rw_script_input: Entity<TextField>,
    pub dns_local_input: Entity<TextField>,
    pub dns_remote_input: Entity<TextField>,
    pub dns_fallback_input: Entity<TextField>,
    pub dns_fakeip_range_input: Entity<TextField>,
    pub host_domain_input: Entity<TextField>,
    pub host_ip_input: Entity<TextField>,
}

static ACTIVE_SYS_PROXY_ON: AtomicBool = AtomicBool::new(false);
static ACTIVE_SYS_PROXY_PORT: AtomicU16 = AtomicU16::new(7890);

fn proxy_lockfile_path(data_dir: &Path) -> PathBuf {
    data_dir.join("proxy.active.lock")
}

fn sync_sys_proxy_lockfile(data_dir: &Path, enabled: bool, port: u16) {
    ACTIVE_SYS_PROXY_ON.store(enabled, Ordering::SeqCst);
    ACTIVE_SYS_PROXY_PORT.store(port, Ordering::SeqCst);
    let lock = proxy_lockfile_path(data_dir);
    if enabled {
        let _ = std::fs::create_dir_all(data_dir);
        let _ = std::fs::write(&lock, format!("127.0.0.1:{}", port));
    } else {
        let _ = std::fs::remove_file(&lock);
    }
}

/// Checks for a stale `proxy.active.lock` left behind by a crash or SIGKILL and cleans up the OS proxy.
fn recover_stale_proxy_on_startup(
    data_dir: &Path,
    fallback_port: u16,
    bypass: &[String],
) -> Option<String> {
    let lock = proxy_lockfile_path(data_dir);
    if !lock.exists() {
        return None;
    }
    let raw = std::fs::read_to_string(&lock).unwrap_or_default();
    let port = raw
        .trim()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(fallback_port);
    let _ = apply_system_proxy_with_bypass("127.0.0.1", port, false, bypass);
    let _ = std::fs::remove_file(&lock);
    ACTIVE_SYS_PROXY_ON.store(false, Ordering::SeqCst);
    ACTIVE_SYS_PROXY_PORT.store(port, Ordering::SeqCst);
    Some(crate::i18n::t1("检测到上次异常退出残留的系统代理锁 (:{0})，已自动关闭系统代理以防断网", &(port)))
}

/// Installs a global panic hook that restores OS proxy settings, removes `proxy.active.lock`,
/// and records the panic + backtrace to `<data_dir>/crash.log` (rotating above 512 KB).
pub fn install_production_panic_hook(data_dir: PathBuf) {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if ACTIVE_SYS_PROXY_ON.swap(false, Ordering::SeqCst) {
            let port = ACTIVE_SYS_PROXY_PORT.load(Ordering::SeqCst);
            let _ = apply_system_proxy_with_bypass("127.0.0.1", port, false, &[]);
        }
        let _ = std::fs::remove_file(proxy_lockfile_path(&data_dir));

        let log_path = data_dir.join("crash.log");
        let _ = std::fs::create_dir_all(&data_dir);
        let too_big = std::fs::metadata(&log_path)
            .map(|m| m.len() > 512 * 1024)
            .unwrap_or(false);
        let mut file_opts = std::fs::OpenOptions::new();
        file_opts.create(true).write(true);
        if too_big {
            file_opts.truncate(true);
        } else {
            file_opts.append(true);
        }
        if let Ok(mut f) = file_opts.open(&log_path) {
            use std::io::Write;
            let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
            let bt = std::backtrace::Backtrace::force_capture();
            let _ = writeln!(f, "\n=== NetPrism Panic @ {} ===\n{}\n{}\n", ts, info, bt);
        }
        prev(info);
    }));
}

impl NetPrismApp {
    pub fn new(cx: &mut Context<Self>) -> Self {
        let data_dir = default_data_dir();
        let profile_store = ProfileStore::load_or_init(&data_dir);
        let mut config = profile_store.load_profile(&data_dir, &profile_store.active_id);
        crate::i18n::set_locale(config.ui.locale);
        let stale_proxy_notice = recover_stale_proxy_on_startup(
            &data_dir,
            config.mixed_port,
            &config.system_proxy_bypass,
        );
        // Transient runtime flags must never report false running state across restarts.
        config.proxy_enabled = false;
        config.mitm.enabled = false;
        config.ponte_enabled = false;
        let wallpapers_dir = locate_wallpapers_dir();
        let has_initial_wp = resolve_wp_path(&wallpapers_dir, &config).is_some();
        theme::apply_ui_config(&config.ui, has_initial_wp);
        let shared_route_config = Arc::new(RwLock::new(config.clone()));
        let singbox_path = locate_sing_box();
        let running_apps: Vec<RunningApp> = list_running_apps().into_iter().take(60).collect();

        let icon_cache_dir = data_dir.join("icon-cache");
        let mut app_icon_cache = HashMap::new();
        for ra in running_apps.iter().take(36) {
            if let Some(png) = extract_app_icon_png(&ra.app_bundle_or_dir, &icon_cache_dir) {
                app_icon_cache.insert(ra.app_bundle_or_dir.clone(), png);
            }
        }
        for ar in &config.app_rules {
            let val = ar.matcher.value();
            if !app_icon_cache.contains_key(val) {
                if let Some(png) = extract_app_icon_png(val, &icon_cache_dir) {
                    app_icon_cache.insert(val.to_string(), png);
                }
            }
        }

        let (ca, ca_error) = match CaAuthority::load_or_create(&data_dir.join("ca")) {
            Ok(authority) => (Some(Arc::new(authority)), None),
            Err(err) => (None, Some(err.to_string())),
        };
        let ca_trusted = is_ca_trusted();
        let daemon_installed = is_daemon_installed();
        let lan_ip = detect_lan_ipv4();
        let lan_devices = list_lan_devices();
        let gateway_enabled = is_ip_forwarding_enabled();
        let menubar = MenuBarController::init();

        let capture_store = Arc::new(RwLock::new(CaptureStore::new(
            2000,
            config.mitm.body_spill_bytes,
            data_dir.join("capture-spill"),
        )));
        let packet_store = Arc::new(RwLock::new(PacketStore::new(5000)));
        let log_hub = Arc::new(LogHub::new(1000));
        log_hub.push(
            "System",
            LogLevel::Info,
            crate::i18n::t2("NetPrism 启动 · Profile [{0}] · sing-box {1}", &(profile_store.active_name()), &(singbox_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| crate::i18n::t("未检测到").into()))),
        );
        let rewrite_rules = Arc::new(RwLock::new(Vec::new()));
        let breakpoint_rules = Arc::new(RwLock::new(config.breakpoint_rules.clone()));
        let breakpoint_hub = Arc::new(BreakpointHub::new());
        let mut sup_inner = SingBoxSupervisor::new(&data_dir);
        let (log_tx, mut log_rx) = tokio::sync::mpsc::unbounded_channel::<(String, String)>();
        sup_inner.set_log_sender(log_tx);
        let supervisor = Arc::new(tokio::sync::Mutex::new(sup_inner));

        let tokio_rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("failed to build tokio runtime"),
        );

        // Verify actual daemon running state on cold start with a short timeout.
        config.proxy_enabled = if DaemonClient::is_available() {
            tokio_rt
                .block_on(async {
                    tokio::time::timeout(
                        Duration::from_millis(300),
                        DaemonClient::send(&DaemonRequest::Status),
                    )
                    .await
                })
                .ok()
                .and_then(|r| r.ok())
                .map(|resp| matches!(resp, DaemonResponse::Status(s) if s.running))
                .unwrap_or(false)
        } else {
            false
        };

        let log_hub_sb = Arc::clone(&log_hub);
        tokio_rt.spawn(async move {
            while let Some((stream, line)) = log_rx.recv().await {
                let clean = strip_ansi_codes(&line);
                let lower = clean.to_ascii_lowercase();
                let lvl = if lower.contains("error") || lower.contains("fatal") {
                    LogLevel::Error
                } else if lower.contains("warn") || stream == "stderr" {
                    LogLevel::Warn
                } else {
                    LogLevel::Info
                };
                log_hub_sb.push("sing-box", lvl, clean);
            }
        });

        let default_target = config
            .outbound_tags()
            .into_iter()
            .next()
            .unwrap_or_else(|| "Proxy".into());
        let selected_app_rule_id = config.app_rules.first().map(|r| r.id.clone());

        let w_prof = cx.entity().downgrade();
        let new_profile_input = cx.new(|cx| {
            TextField::new("新配置名称（如 游戏专线）", "", cx).with_submit(move |_, _, cx| {
                let _ = w_prof.update(cx, |app, cx| {
                    app.create_new_profile(cx);
                    cx.notify();
                });
            })
        });
        let picker_search_input = cx.new(|cx| TextField::new("搜索策略组或节点...", "", cx));
        let activity_filter_input =
            cx.new(|cx| TextField::new("筛选进程 / 域名 / 规则 / 节点...", "", cx));
        let log_search_input = cx.new(|cx| TextField::new("搜索日志关键字...", "", cx));
        let app_search_input = cx.new(|cx| TextField::new("搜索应用名称或路径...", "", cx));
        let node_search_input =
            cx.new(|cx| TextField::new("筛选节点名称 / 地区 / 协议...", "", cx));
        let app_extra_matcher_input =
            cx.new(|cx| TextField::new("附加子进程名或路径 (如 GameLauncher.exe)", "", cx));
        let app_weak = cx.entity().downgrade();
        let sub_url_input = cx.new(|cx| {
            TextField::new(
                "粘贴 Surge [Proxy] / Clash YAML / 订阅 URL / 节点链接... (支持 Cmd+A / 双击全选)",
                "",
                cx,
            )
            .multiline_paste(true)
            .with_submit(move |_, _, cx| {
                let _ = app_weak.update(cx, |app, cx| {
                    app.import_subscription_input(cx);
                    cx.notify();
                });
            })
        });
        let w_rule_test = cx.entity().downgrade();
        let rule_test_input = cx.new(|cx| {
            TextField::new("输入域名、IPv4 或进程名进行实时匹配测试", "", cx).with_submit(
                move |_, _, cx| {
                    let _ = w_rule_test.update(cx, |app, cx| {
                        app.run_rule_test(cx);
                        cx.notify();
                    });
                },
            )
        });
        let rule_pattern_input = cx.new(|cx| {
            TextField::new("输入域名 / IP-CIDR / GeoSite，例如 youtube.com", "", cx)
        });
        let rule_search_input = cx.new(|cx| TextField::new("筛选规则...", "", cx));
        let mod_name_input = cx.new(|cx| TextField::new("模块名称，如 公司内网直连", "", cx));
        let mod_domain_input =
            cx.new(|cx| TextField::new("匹配域名后缀，如 corp.internal", "", cx));
        let sgmodule_input = cx.new(|cx| {
            TextField::new(
                "粘贴完整 Surge .sgmodule 内容 (#!name / [Rule] / [URL Rewrite] / [MITM] / [Script])",
                "",
                cx,
            )
            .multiline_paste(true)
        });
        let mitm_hostnames_input = cx.new(|cx| {
            TextField::new(
                "-*.apple.com, -*.icloud.com, *",
                config.mitm.hostnames.join(", "),
                cx,
            )
        });
        let ponte_token_input = cx.new(|cx| {
            TextField::new("Ponte 访问密钥 Token", config.ponte_token.clone(), cx)
        });
        let cron_name_input = cx.new(|cx| TextField::new("脚本名称，如 每日状态检查", "", cx));
        let cron_script_input = cx.new(|cx| {
            TextField::new(
                "JS 代码 (支持 $persistentStore / $notification.post / console.log)",
                "",
                cx,
            )
            .multiline_paste(true)
        });
        let capture_filter_input =
            cx.new(|cx| TextField::new("筛选域名 / 路径 / 状态码...", "", cx));
        let wireshark_filter_input = cx.new(|cx| {
            TextField::new(
                "显示过滤器: app == Chrome && port == 443 | tcp | udp | dns | tls | quic | ip == 1.1.1.1",
                "",
                cx,
            )
        });
        let cmd_palette_input = cx.new(|cx| {
            TextField::new("输入命令、页面、节点或工具名 (如: dns / ssh / 抓包 / 弱网 / kill)...", "", cx)
        });
        let w_dns_lab = cx.entity().downgrade();
        let dns_lab_domain_input = cx.new(|cx| {
            TextField::new("输入域名，例如 github.com", "", cx).with_submit(
                move |_, _, cx| {
                    let _ = w_dns_lab.update(cx, |app, cx| {
                        app.run_dns_lab_now(cx);
                        cx.notify();
                    });
                },
            )
        });
        let w_tls = cx.entity().downgrade();
        let tls_host_input = cx.new(|cx| {
            TextField::new("输入域名或 host:port，例如 github.com:443", "", cx)
                .with_submit(move |_, _, cx| {
                    let _ = w_tls.update(cx, |app, cx| {
                        app.run_tls_inspect_now(cx);
                        cx.notify();
                    });
                })
        });
        let w_scan = cx.entity().downgrade();
        let scan_host_input = cx.new(|cx| {
            TextField::new("目标 IP 或域名，例如 127.0.0.1", "", cx).with_submit(
                move |_, _, cx| {
                    let _ = w_scan.update(cx, |app, cx| {
                        app.run_port_scan_now(cx);
                        cx.notify();
                    });
                },
            )
        });
        let scan_ports_input = cx.new(|cx| TextField::new("端口列表，如 22,80,443,3306,5432,6379,7890,8080", "", cx));
        let w_trace = cx.entity().downgrade();
        let trace_host_input = cx.new(|cx| {
            TextField::new("路由追踪目标，例如 1.1.1.1", "", cx).with_submit(
                move |_, _, cx| {
                    let _ = w_trace.update(cx, |app, cx| {
                        app.run_traceroute_now(cx);
                        cx.notify();
                    });
                },
            )
        });
        let sock_host_input = cx.new(|cx| TextField::new("主机", "", cx));
        let sock_port_input = cx.new(|cx| TextField::new("端口", "", cx));
        let sock_payload_input = cx.new(|cx| TextField::new("发送内容 (Text 或 Hex 如 50 49 4e 47)", "", cx));
        let fwd_local_input = cx.new(|cx| TextField::new("本地端口 (如 15432)", "", cx));
        let fwd_remote_input = cx.new(|cx| TextField::new("远端 host:port (如 10.0.0.5:5432)", "", cx));
        let decoder_input = cx.new(|cx| TextField::new("粘贴 Base64 / URL / Hex / JWT / JSON 文本...", "", cx));
        let diff_left_input = cx.new(|cx| TextField::new("左侧对比文本 (用 \\n 分行)", "", cx).multiline_paste(true));
        let diff_right_input = cx.new(|cx| TextField::new("右侧对比文本 (用 \\n 分行)", "", cx).multiline_paste(true));
        let w_rep = cx.entity().downgrade();
        let rep_url_input = cx.new(|cx| {
            TextField::new(
                "完整 URL (https://api.example.com/v1/test)",
                "",
                cx,
            )
            .with_submit(move |_, _, cx| {
                let _ = w_rep.update(cx, |app, cx| {
                    app.send_repeater_now(cx);
                    cx.notify();
                });
            })
        });
        let rep_headers_input = cx.new(|cx| TextField::new("Headers (格式 Key: Value; Key2: Value2)", "", cx));
        let rep_body_input = cx.new(|cx| TextField::new("请求 Body (JSON / Form / 文本)", "", cx).multiline_paste(true));
        let tun_exclude_input = cx.new(|cx| {
            TextField::new(
                "CIDR 逗号分隔",
                config.tun.route_exclude_address.join(", "),
                cx,
            )
        });
        let tun_bypass_ports_input = cx.new(|cx| {
            TextField::new(
                "免 Sniff 端口逗号分隔",
                config
                    .tun
                    .bypass_sniff_ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                cx,
            )
        });
        let chaos_host_input = cx.new(|cx| {
            TextField::new("作用域名关键字 (留空=全部抓包流量)", config.chaos.host_contains.clone(), cx)
        });
        let chaos_delay_input = cx.new(|cx| {
            TextField::new("延迟 ms", config.chaos.delay_ms.to_string(), cx)
        });
        let chaos_bw_input = cx.new(|cx| {
            TextField::new("限速 KB/s (0=不限)", config.chaos.bandwidth_kbps.to_string(), cx)
        });
        let chaos_drop_input = cx.new(|cx| {
            TextField::new("丢包 % (0-100)", config.chaos.drop_percent.to_string(), cx)
        });
        let bp_host_input = cx.new(|cx| TextField::new("断点 Host (可留空)", "", cx));
        let bp_path_input = cx.new(|cx| TextField::new("断点 Path，如 /mock/bp", "", cx));
        let bp_override_body_input = cx.new(|cx| {
            TextField::new(
                "伪造响应 JSON (点击「伪造响应 200」时使用)",
                "",
                cx,
            )
            .multiline_paste(true)
        });
        let bp_req_path_input =
            cx.new(|cx| TextField::new("修改请求 Path (留空不改，如 /v2/debug)", "", cx));
        let bp_req_header_input =
            cx.new(|cx| TextField::new("附加请求 Header (格式 Key: Value)", "", cx));
        let bp_req_body_input =
            cx.new(|cx| TextField::new("覆盖请求 Body (留空不改)", "", cx).multiline_paste(true));
        let rw_name_input = cx.new(|cx| TextField::new("规则名称", "", cx));
        let rw_host_input = cx.new(|cx| TextField::new("匹配 Host (可留空)", "", cx));
        let rw_path_input = cx.new(|cx| TextField::new("匹配 Path，如 /api/config", "", cx));
        let rw_body_input = cx.new(|cx| {
            TextField::new("Map Local JSON 响应体 (留空则仅改写 Header)", "", cx)
        });
        let rw_map_remote_input =
            cx.new(|cx| TextField::new("Map Remote 目标 URL (如 http://127.0.0.1:8080/v2)", "", cx));
        let rw_replace_from_input =
            cx.new(|cx| TextField::new("Body 查找文本 (如 \"vip\":false)", "", cx));
        let rw_replace_to_input =
            cx.new(|cx| TextField::new("Body 替换为 (如 \"vip\":true)", "", cx));
        let rw_script_input = cx.new(|cx| {
            TextField::new(
                "Surge JS 或 DSL，如 let o=JSON.parse($response.body); o.vip=true; $done({body:JSON.stringify(o)});",
                "",
                cx,
            )
            .multiline_paste(true)
        });
        let dns_local_input =
            cx.new(|cx| TextField::new("国内 DNS", config.dns.local_dns.clone(), cx));
        let dns_remote_input =
            cx.new(|cx| TextField::new("远程 DNS (DoH/DoT)", config.dns.remote_dns.clone(), cx));
        let dns_fallback_input =
            cx.new(|cx| TextField::new("备用 DNS", config.dns.fallback_dns.clone(), cx));
        let dns_fakeip_range_input = cx.new(|cx| {
            TextField::new("Fake-IP 网段", config.dns.fake_ip_inet4_range.clone(), cx)
        });
        let host_domain_input = cx.new(|cx| TextField::new("域名，例如 api.dev.local", "", cx));
        let host_ip_input = cx.new(|cx| TextField::new("IP，例如 127.0.0.1", "", cx));
        let w_diag = cx.entity().downgrade();
        let diag_host_input = cx.new(|cx| {
            TextField::new(
                "输入域名或 IP，例如 www.google.com 或 1.1.1.1",
                "",
                cx,
            )
            .with_submit(move |_, _, cx| {
                let _ = w_diag.update(cx, |app, cx| {
                    app.run_diagnostics(cx);
                    cx.notify();
                });
            })
        });

        let initial_eval = None;

        let system_proxy_applied = if stale_proxy_notice.is_some() {
            false
        } else {
            is_system_proxy_enabled_for("127.0.0.1", config.mixed_port)
        };
        if let Some(ref msg) = stale_proxy_notice {
            log_hub.push("System", LogLevel::Warn, msg.clone());
        }
        ACTIVE_SYS_PROXY_ON.store(system_proxy_applied, Ordering::SeqCst);
        ACTIVE_SYS_PROXY_PORT.store(config.mixed_port, Ordering::SeqCst);
        let launch_at_login = is_launch_at_login_enabled();
        let node_tag_input = cx.new(|cx| TextField::new("节点名称，例如 HK-专线-01", "", cx));
        let node_server_input = cx.new(|cx| TextField::new("服务器域名或 IP", "", cx));
        let node_port_input = cx.new(|cx| TextField::new("端口 (1-65535)", "443", cx));
        let node_secret_input = cx.new(|cx| TextField::new("密码 / UUID", "", cx));
        let node_method_input = cx.new(|cx| TextField::new("加密方式 / Flow / 用户名", "", cx));
        let node_sni_input = cx.new(|cx| TextField::new("SNI (可选)", "", cx));
        let node_ws_path_input = cx.new(|cx| TextField::new("WS/gRPC Path (可选)", "", cx));
        let node_detour_input = cx.new(|cx| TextField::new("前置中转节点 Tag (留空直连，用于代理链)", "", cx));
        let node_reality_pk_input = cx.new(|cx| TextField::new("Reality PublicKey (pbk)", "", cx));
        let node_reality_sid_input = cx.new(|cx| TextField::new("Reality ShortID (sid)", "", cx));
        let node_ws_host_input = cx.new(|cx| TextField::new("WS / HTTPUpgrade Host", "", cx));
        let node_grpc_svc_input = cx.new(|cx| TextField::new("gRPC ServiceName", "", cx));
        let node_alpn_input = cx.new(|cx| TextField::new("ALPN (逗号分隔, 如 h3,h2)", "", cx));
        let node_obfs_input = cx.new(|cx| TextField::new("HY2 Obfs (如 salamander)", "", cx));
        let node_obfs_pw_input = cx.new(|cx| TextField::new("HY2 Obfs 密码", "", cx));
        let node_wg_addr_input = cx.new(|cx| TextField::new("WireGuard 内网地址 (如 172.16.0.2/32)", "", cx));
        let node_wg_peer_pk_input = cx.new(|cx| TextField::new("WireGuard Peer PublicKey", "", cx));
        let node_ssh_key_input = cx.new(|cx| TextField::new("SSH 私钥 PEM (可选)", "", cx).multiline_paste(true));
        let sub_include_input = cx.new(|cx| TextField::new("订阅保留正则 (可选, 如 HK|JP|US)", "", cx));
        let sub_exclude_input = cx.new(|cx| TextField::new("订阅过滤正则 (如 剩余|流量|过期|官网)", "", cx));
        let sub_edit_name_input = cx.new(|cx| TextField::new("订阅名称", "", cx));
        let sub_edit_url_input = cx.new(|cx| TextField::new("订阅链接或本地文件路径", "", cx));
        let sub_edit_interval_input = cx.new(|cx| TextField::new("自动更新间隔（小时，0 为手动）", "0", cx));
        let sub_raw_editor_input = cx.new(|cx| {
            TextField::new("粘贴完整订阅配置 (YAML / Surge / JSON / Base64) 以替换保存", "", cx)
                .multiline_paste(true)
        });
        let rw_req_hdr_input = cx.new(|cx| TextField::new("新增请求头 (K: V; K2: V2)", "", cx));
        let rw_resp_hdr_input = cx.new(|cx| TextField::new("新增响应头 (K: V; K2: V2)", "", cx));
        let rw_url_regex_input = cx.new(|cx| TextField::new("URL 正则匹配 (可选, 用于 302/拦截)", "", cx));
        let rw_url_redirect_input = cx.new(|cx| TextField::new("正则重定向目标 URL (可选)", "", cx));
        let rw_map_local_file_input = cx.new(|cx| TextField::new("Map Local 磁盘文件路径 (热更新)", "", cx));
        let mtr_target_input = cx.new(|cx| TextField::new("目标域名或 IP", "", cx));
        let mtr_port_input = cx.new(|cx| TextField::new("端口", "", cx));
        let bench_url_input = cx.new(|cx| TextField::new("https://example.com/", "", cx));
        let bench_conc_input = cx.new(|cx| TextField::new("并发", "8", cx));
        let bench_total_input = cx.new(|cx| TextField::new("总请求", "40", cx));
        let ws_url_input = cx.new(|cx| TextField::new("ws:// 或 wss:// 或 SSE http(s):// URL", "", cx));
        let ws_send_input = cx.new(|cx| TextField::new("输入要发送的 WS 文本 / JSON...", "", cx));
        let local_srv_port_input = cx.new(|cx| TextField::new("监听端口", "18999", cx));
        let local_srv_dir_input = cx.new(|cx| TextField::new("静态共享目录路径", "", cx));
        let local_srv_status_input = cx.new(|cx| TextField::new("状态码", "200", cx));
        let local_srv_body_input = cx.new(|cx| TextField::new("Webhook 响应 Body", "", cx));
        let cidr_input = cx.new(|cx| TextField::new("CIDR (IPv4/IPv6)", "", cx));
        let cidr_check_ip_input = cx.new(|cx| TextField::new("检测 IP 是否归属", "", cx));
        let rdap_query_input = cx.new(|cx| TextField::new("IP 或域名 (如 1.1.1.1 / github.com)", "", cx));
        let wol_mac_input = cx.new(|cx| TextField::new("目标 MAC (AA:BB:CC:DD:EE:FF)", "", cx));
        let wol_bcast_input = cx.new(|cx| TextField::new("广播地址", "255.255.255.255", cx));
        let grp_name_input = cx.new(|cx| TextField::new("策略组名称，例如 Streaming", "", cx));
        let grp_members_input = cx.new(|cx| TextField::new("成员名逗号分隔，留空自动加入全部节点", "", cx));
        let grp_include_input = cx.new(|cx| TextField::new("正则包含筛选 (可选，如 香港|HK)", "", cx));
        let grp_exclude_input = cx.new(|cx| TextField::new("正则排除筛选 (可选，如 官网|剩余)", "", cx));
        let grp_interval_input = cx.new(|cx| TextField::new("测速间隔秒", "180", cx));
        let grp_tolerance_input = cx.new(|cx| TextField::new("容差 ms", "50", cx));
        let rule_note_input = cx.new(|cx| TextField::new("规则备注 (可选)", "", cx));
        let override_script_input = cx.new(|cx| {
            TextField::new(
                "function transform(config) { return config; }",
                config.override_script.clone(),
                cx,
            )
            .multiline_paste(true)
        });
        let capture_body_search_input = cx.new(|cx| TextField::new("在 Body 中搜索关键词...", "", cx));
        let rw_del_hdr_input = cx.new(|cx| TextField::new("删除响应 Header (逗号分隔，如 X-Powered-By)", "", cx));
        let port_mixed_input = cx.new(|cx| TextField::new("Mixed", config.mixed_port.to_string(), cx));
        let port_mitm_input = cx.new(|cx| TextField::new("MITM", config.mitm.listen_port.to_string(), cx));
        let port_egress_input = cx.new(|cx| TextField::new("Egress", config.mitm.egress_socks_port.to_string(), cx));
        let port_clash_input = cx.new(|cx| TextField::new("Clash API", config.clash_api_port.to_string(), cx));
        let sys_bypass_input = cx.new(|cx| TextField::new("绕过域名 (逗号分隔)", config.system_proxy_bypass.join(", "), cx));
        let egress_socks_enabled =
            Arc::new(std::sync::atomic::AtomicBool::new(config.proxy_enabled));
        let proxy_initially_enabled = config.proxy_enabled;
        let mut app = Self {
            active_tab: ActiveTab::Overview,
            toolkit_sub_tab: ToolkitSubTab::Hub,
            capture_sub_tab: CaptureSubTab::Packets,
            capture_inspector_tab: CaptureInspectorTab::Summary,
            capture_body_mode: CaptureBodyMode::Response,
            capture_proto_filter: CaptureProtocolFilter::All,
            follow_stream_packet_id: None,
            show_command_palette: false,
            cmd_palette_input,
            listening_ports: Vec::new(),
            net_interfaces: Vec::new(),
            routing_table: String::new(),
            conflict_checks: Vec::new(),
            radar_slot: Arc::new(RwLock::new(None)),
            radar_loading: false,
            dns_lab_domain_input,
            dns_lab_type: "A".into(),
            dns_lab_report: None,
            dns_lab_running: false,
            dns_lab_slot: Arc::new(RwLock::new(None)),
            tls_host_input,
            tls_result: None,
            tls_running: false,
            tls_slot: Arc::new(RwLock::new(None)),
            scan_host_input,
            scan_ports_input,
            scan_results: Vec::new(),
            scan_running: false,
            scan_slot: Arc::new(RwLock::new(None)),
            trace_host_input,
            trace_output: String::new(),
            trace_running: false,
            trace_slot: Arc::new(RwLock::new(None)),
            sock_proto: "TCP".into(),
            sock_host_input,
            sock_port_input,
            sock_payload_input,
            sock_hex_mode: false,
            sock_output: String::new(),
            sock_running: false,
            sock_slot: Arc::new(RwLock::new(None)),
            fwd_local_input,
            fwd_remote_input,
            fwd_via_proxy: false,
            port_forward_mgr: Arc::new(PortForwardManager::new()),
            active_forwards: Vec::new(),
            decoder_input,
            decoder_output: String::new(),
            decoder_mode: "b64_decode".into(),
            diff_left_input,
            diff_right_input,
            diff_lines: Vec::new(),
            rep_method: "GET".into(),
            rep_url_input,
            rep_headers_input,
            rep_body_input,
            rep_via_proxy: false,
            rep_running: false,
            rep_response: None,
            rep_prev_body: None,
            rep_diff_mode: false,
            rep_slot: Arc::new(RwLock::new(None)),
            tun_exclude_input,
            tun_bypass_ports_input,
            chaos_host_input,
            chaos_delay_input,
            chaos_bw_input,
            chaos_drop_input,
            lan_ip,
            lan_devices,
            gateway_enabled,
            ponte_handle: None,
            sgmodule_fetch_result: Arc::new(RwLock::new(None)),
            fetching_sgmodule: false,
            cron_result_slot: Arc::new(RwLock::new(Vec::new())),
            profile_store,
            show_profile_menu: false,
            active_picker: None,
            active_modal: None,
            context_menu: None,
            config,
            shared_route_config,
            running_apps,
            wallpapers_dir,
            app_icon_cache,
            data_dir,
            singbox_path,
            compiled_json: String::new(),
            status_banner: stale_proxy_notice.unwrap_or_else(|| crate::i18n::t("就绪").into()),
            show_config_preview: false,
            selected_capture_id: None,
            selected_app_rule_id,
            capture_split_ratio: 0.52,
            dragging_capture_split: false,
            capture_sort_col: CaptureSortColumn::Id,
            capture_sort_asc: false,
            rule_eval_result: initial_eval,
            ca,
            ca_error,
            ca_trusted,
            daemon_installed,
            system_proxy_applied,
            launch_at_login,
            live_group_now: HashMap::new(),
            group_now_slot: Arc::new(RwLock::new(None)),
            exit_ip_info: None,
            checking_exit_ip: false,
            exit_ip_slot: Arc::new(RwLock::new(None)),
            full_exit_report: None,
            full_exit_running: false,
            full_exit_slot: Arc::new(RwLock::new(None)),
            split_matrix_results: Vec::new(),
            split_matrix_running: false,
            split_matrix_slot: Arc::new(RwLock::new(None)),
            speed_test_result: None,
            speed_test_running: false,
            speed_test_slot: Arc::new(RwLock::new(None)),
            latency_test_ids: Vec::new(),
            latency_skipped_count: 0,
            pending_exit_recheck_at: None,
            activity_sort: ActivitySortCol::BytesDesc,
            activity_proto_filter: ActivityProtoFilter::All,
            cron_last_instant: HashMap::new(),
            egress_socks_enabled,
            has_conn_baseline: false,
            pending_sub_refresh_ids: std::collections::VecDeque::new(),
            menubar,
            diag_host_input,
            diag_output: String::new(),
            diag_running: false,
            diag_result_slot: Arc::new(RwLock::new(None)),
            capture_store,
            packet_store,
            selected_packet_id: None,
            wireshark_filter_input,
            wireshark_paused: false,
            utun_sniffer_active: false,
            utun_sniffer_iface: String::new(),
            last_daemon_pkt_id: 0,
            daemon_pkt_slot: Arc::new(RwLock::new(None)),
            last_conn_bytes: HashMap::new(),
            last_mirrored_capture_id: 0,
            log_hub,
            last_log_len: 0,
            log_level_filter: None,
            log_source_filter: None,
            rewrite_rules,
            breakpoint_rules,
            breakpoint_hub,
            pending_breakpoints: Vec::new(),
            mitm_handle: None,
            dns_capture_handle: None,
            supervisor,
            tokio_rt,
            testing_latency: false,
            latency_results: Arc::new(RwLock::new(HashMap::new())),
            sub_fetch_result: Arc::new(RwLock::new(None)),
            fetching_sub: false,
            sub_last_feedback: None,
            node_search_input,
            node_sort_mode: NodeSortMode::Default,
            node_hide_timeout: false,
            node_sub_filter: None,
            node_region_grouped: true,
            collapsed_regions: std::collections::HashSet::new(),
            show_sub_import_bar: false,
            ruleset_syncing: false,
            ruleset_sync_slot: Arc::new(RwLock::new(None)),
            ip_intel_running: false,
            ip_intel_slot: Arc::new(RwLock::new(None)),
            collapsed_groups: std::collections::HashSet::new(),
            node_edit_proto: ProxyProtocol::Shadowsocks,
            node_edit_tls: false,
            node_edit_skip_cert: false,
            node_tag_input,
            node_server_input,
            node_port_input,
            node_secret_input,
            node_method_input,
            node_sni_input,
            node_ws_path_input,
            node_detour_input,
            node_reality_pk_input,
            node_reality_sid_input,
            node_ws_host_input,
            node_grpc_svc_input,
            node_alpn_input,
            node_obfs_input,
            node_obfs_pw_input,
            node_wg_addr_input,
            node_wg_peer_pk_input,
            node_ssh_key_input,
            sub_include_input,
            sub_exclude_input,
            sub_edit_name_input,
            sub_edit_url_input,
            sub_edit_interval_input,
            sub_raw_editor_input,
            sub_raw_preview_text: String::new(),
            sub_raw_file_path: String::new(),
            sub_raw_truncated_notice: None,
            show_rule_quick_presets: false,
            sub_filter_include: String::new(),
            sub_filter_exclude: String::new(),
            unlock_report: None,
            unlock_running: false,
            unlock_slot: Arc::new(RwLock::new(None)),
            capture_tree_mode: false,
            capture_tree_host: None,
            diff_base_capture: None,
            rw_req_hdr_input,
            rw_resp_hdr_input,
            rw_url_regex_input,
            rw_url_redirect_input,
            rw_map_local_file_input,
            mtr_target_input,
            mtr_port_input,
            mtr_via_proxy: false,
            mtr_running: false,
            mtr_report: None,
            mtr_slot: Arc::new(RwLock::new(None)),
            bench_url_input,
            bench_conc_input,
            bench_total_input,
            bench_via_proxy: false,
            waterfall_running: false,
            waterfall_report: None,
            waterfall_slot: Arc::new(RwLock::new(None)),
            bench_running: false,
            bench_report: None,
            bench_slot: Arc::new(RwLock::new(None)),
            ws_url_input,
            ws_send_input,
            ws_via_proxy: false,
            ws_connecting: false,
            ws_connect_slot: Arc::new(RwLock::new(None)),
            ws_handle: None,
            ws_messages: Arc::new(RwLock::new(Vec::new())),
            sse_connecting: false,
            sse_connect_slot: Arc::new(RwLock::new(None)),
            sse_handle: None,
            sse_events: Arc::new(RwLock::new(Vec::new())),
            local_srv_port_input,
            local_srv_dir_input,
            local_srv_status_input,
            local_srv_body_input,
            local_srv_mode_static: false,
            local_srv_handle: None,
            local_srv_addr: None,
            webhook_hits: Arc::new(RwLock::new(Vec::new())),
            cidr_input,
            cidr_check_ip_input,
            cidr_result: None,
            cidr_contains_result: None,
            rdap_query_input,
            rdap_running: false,
            rdap_result: None,
            rdap_slot: Arc::new(RwLock::new(None)),
            lan_hosts: Vec::new(),
            lan_scanning: false,
            lan_scan_slot: Arc::new(RwLock::new(None)),
            wol_mac_input,
            wol_bcast_input,
            grp_new_kind: PolicyGroupKind::Select,
            grp_name_input,
            grp_members_input,
            grp_include_input,
            grp_exclude_input,
            grp_interval_input,
            grp_tolerance_input,
            rule_note_input,
            override_script_input,
            override_last_error: None,
            capture_body_pretty: true,
            capture_body_search_input,
            proxy_started_at: if proxy_initially_enabled { Some(Instant::now()) } else { None },
            proxy_op_gen: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            confirm_reset_clean: false,
            shutdown_done: false,
            latency_done: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            watchdog_slot: Arc::new(RwLock::new(None)),
            self_check_items: Vec::new(),
            self_check_running: false,
            self_check_slot: Arc::new(RwLock::new(None)),
            activity_sub_tab: ActivitySubTab::Active,
            closed_connections: std::collections::VecDeque::new(),
            analytics_conn_bytes: HashMap::new(),
            traffic_by_process: HashMap::new(),
            traffic_by_host: HashMap::new(),
            traffic_by_outbound: HashMap::new(),
            rule_hit_counts: HashMap::new(),
            toasts: Vec::new(),
            next_toast_id: 1,
            cmd_palette_selected: 0,
            rule_source_filter: RuleSourceFilter::All,
            rw_del_hdr_input,
            port_mixed_input,
            port_mitm_input,
            port_egress_input,
            port_clash_input,
            sys_bypass_input,
            last_capture_len: 0,
            last_mitm_bytes: 0,
            last_bp_count: 0,
            tick_counter: 0,
            proxy_runtime_msg: Arc::new(RwLock::new(None)),
            last_reloaded_json: String::new(),
            os_action_result: Arc::new(RwLock::new(None)),
            conn_snapshot_slot: Arc::new(RwLock::new(None)),
            active_connections: Vec::new(),
            total_up_bytes: 0,
            total_down_bytes: 0,
            up_speed_bps: 0,
            down_speed_bps: 0,
            traffic_history: TrafficHistory::new(),
            new_rule_kind: RuleKind::DomainSuffix,
            new_rule_target: default_target,
            new_bp_response: false,
            new_profile_input,
            picker_search_input,
            activity_filter_input,
            log_search_input,
            app_search_input,
            app_extra_matcher_input,
            sub_url_input,
            rule_test_input,
            rule_pattern_input,
            rule_search_input,
            mod_name_input,
            mod_domain_input,
            sgmodule_input,
            mitm_hostnames_input,
            ponte_token_input,
            cron_name_input,
            cron_script_input,
            capture_filter_input,
            bp_host_input,
            bp_path_input,
            bp_override_body_input,
            bp_req_path_input,
            bp_req_header_input,
            bp_req_body_input,
            rw_name_input,
            rw_host_input,
            rw_path_input,
            rw_body_input,
            rw_map_remote_input,
            rw_replace_from_input,
            rw_replace_to_input,
            rw_script_input,
            dns_local_input,
            dns_remote_input,
            dns_fallback_input,
            dns_fakeip_range_input,
            host_domain_input,
            host_ip_input,
        };
        app.recompile();
        if app.config.proxy_enabled {
            app.last_reloaded_json = app.compiled_json.clone();
        }
        app.start_auto_refresh_loop(cx);
        app
    }

    fn start_auto_refresh_loop(&self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(250))
                    .await;
                let keep_going = this.update(cx, |app, cx| {
                    let mut changed = false;
                    app.tick_counter = app.tick_counter.wrapping_add(1);

                    // 0. Auto-expire floating toasts after 4 seconds.
                    let before_toasts = app.toasts.len();
                    app.toasts.retain(|t| t.created_at.elapsed().as_secs_f32() < 4.0);
                    if app.toasts.len() != before_toasts {
                        changed = true;
                    }

                    // 1. Live capture auto-refresh + mirror MITM/SOCKS5/DNS entries into Wireshark PacketStore.
                    let cur_len = app.capture_store.read().map(|s| s.len()).unwrap_or(0);
                    if cur_len != app.last_capture_len {
                        app.last_capture_len = cur_len;
                        if !app.wireshark_paused {
                            let new_entries: Vec<CapturedExchange> = app
                                .capture_store
                                .read()
                                .map(|s| {
                                    s.entries()
                                        .into_iter()
                                        .filter(|e| e.id > app.last_mirrored_capture_id)
                                        .collect()
                                })
                                .unwrap_or_default();
                            if !new_entries.is_empty() {
                                let max_id = new_entries
                                    .iter()
                                    .map(|e| e.id)
                                    .max()
                                    .unwrap_or(app.last_mirrored_capture_id);
                                app.last_mirrored_capture_id = max_id;
                                if let Ok(mut ps) = app.packet_store.write() {
                                    for ex in new_entries.into_iter().rev() {
                                        let is_udp = matches!(
                                            ex.protocol,
                                            CaptureProtocol::Udp | CaptureProtocol::Dns
                                        );
                                        let l4 = if is_udp { "UDP" } else { "TCP" };
                                        let app_proto = match ex.protocol {
                                            CaptureProtocol::Http => "HTTP",
                                            CaptureProtocol::Https | CaptureProtocol::Http2 => "HTTPS",
                                            CaptureProtocol::WebSocket => "WS",
                                            CaptureProtocol::Dns => "DNS",
                                            CaptureProtocol::Udp => "UDP",
                                            CaptureProtocol::Tcp => "TCP",
                                        };
                                        let dst_port = if ex.remote_port > 0 {
                                            ex.remote_port
                                        } else {
                                            match ex.protocol {
                                                CaptureProtocol::Dns => 53,
                                                CaptureProtocol::Https | CaptureProtocol::Http2 => 443,
                                                CaptureProtocol::Http => 80,
                                                _ => ex
                                                    .host
                                                    .rsplit_once(':')
                                                    .and_then(|(_, p)| p.parse::<u16>().ok())
                                                    .unwrap_or(443),
                                            }
                                        };
                                        let host_only = ex
                                            .host
                                            .split(':')
                                            .next()
                                            .unwrap_or(&ex.host)
                                            .to_string();
                                        let proc_name = ex
                                            .process_name
                                            .clone()
                                            .unwrap_or_else(|| "System".into());
                                        let src_label = if ex.protocol == CaptureProtocol::Dns {
                                            "DNS Capture"
                                        } else {
                                            "MITM"
                                        };
                                        let info = format!(
                                            "{} {} → {} ({} B)",
                                            ex.method,
                                            ex.path,
                                            if ex.status > 0 {
                                                format!("HTTP {}", ex.status)
                                            } else {
                                                ex.protocol.label().to_string()
                                            },
                                            ex.req_body_len + ex.resp_body_len
                                        );
                                        let payload_preview = if !ex.resp_body_preview.is_empty() {
                                            ex.resp_body_preview.as_bytes()
                                        } else {
                                            ex.req_body_preview.as_bytes()
                                        };
                                        let pkt = build_synthetic_packet(
                                            src_label,
                                            &proc_name,
                                            "",
                                            "127.0.0.1",
                                            0,
                                            &host_only,
                                            dst_port,
                                            &host_only,
                                            l4,
                                            app_proto,
                                            ex.matched_rule.as_deref().unwrap_or(""),
                                            &info,
                                            payload_preview,
                                            ex.req_body_len + ex.resp_body_len,
                                        );
                                        ps.push(pkt);
                                    }
                                }
                            }
                        }
                        changed = true;
                    }

                    // 1c. Drain raw `utun` packets streamed from root netprism-daemon.
                    if let Some((active, iface, raw_pkts)) = app
                        .daemon_pkt_slot
                        .write()
                        .ok()
                        .and_then(|mut slot| slot.take())
                    {
                        app.utun_sniffer_active = active;
                        if !iface.is_empty() {
                            app.utun_sniffer_iface = iface;
                        }
                        if !raw_pkts.is_empty() && !app.wireshark_paused {
                            let conns_snapshot = app.active_connections.clone();
                            if let Ok(mut ps) = app.packet_store.write() {
                                for rp in raw_pkts {
                                    if rp.id > app.last_daemon_pkt_id {
                                        app.last_daemon_pkt_id = rp.id;
                                    }
                                    let bytes = decode_hex(&rp.raw_hex);
                                    if let Some(mut pkt) = dissect_raw_packet(&bytes, rp.link_type) {
                                        pkt.timestamp_ms = rp.timestamp_ms;
                                        // Correlate 5-tuple with live Clash API connections.
                                        let matched = conns_snapshot.iter().find(|c| {
                                            let c_dst_port = c.port.parse::<u16>().unwrap_or(0);
                                            let fwd = (c.source_port > 0
                                                && c.source_port == pkt.src_port)
                                                || (!c.destination_ip.is_empty()
                                                    && c.destination_ip == pkt.dst_ip
                                                    && c_dst_port == pkt.dst_port);
                                            let rev = (c.source_port > 0
                                                && c.source_port == pkt.dst_port)
                                                || (!c.destination_ip.is_empty()
                                                    && c.destination_ip == pkt.src_ip
                                                    && c_dst_port == pkt.src_port);
                                            fwd || rev
                                        });
                                        if let Some(c) = matched {
                                            let chain = if c.chains.is_empty() {
                                                c.rule.clone()
                                            } else {
                                                format!("{} → {}", c.rule, c.chains.join("/"))
                                            };
                                            enrich_packet_attribution(
                                                &mut pkt,
                                                &c.process,
                                                &c.process_path,
                                                &c.host,
                                                &chain,
                                            );
                                        }
                                        ps.push(pkt);
                                    }
                                }
                            }
                            changed = true;
                        }
                    }

                    // 1d. Poll daemon utun sniffer every 500ms while proxy is running (+ auto-recover).
                    if app.config.proxy_enabled
                        && !app.wireshark_paused
                        && app.tick_counter % 2 == 0
                        && DaemonClient::is_available()
                    {
                        let after = app.last_daemon_pkt_id;
                        let need_start = !app.utun_sniffer_active && app.tick_counter % 16 == 0;
                        let slot = Arc::clone(&app.daemon_pkt_slot);
                        app.tokio_rt.spawn(async move {
                            if need_start {
                                let _ = DaemonClient::send(&DaemonRequest::StartSniff {
                                    interface: String::new(),
                                })
                                .await;
                            }
                            if let Ok(DaemonResponse::Packets {
                                active,
                                interface,
                                packets,
                            }) = DaemonClient::send(&DaemonRequest::PollPackets {
                                after_id: after,
                                limit: 200,
                            })
                            .await
                            {
                                if let Ok(mut g) = slot.write() {
                                    *g = Some((active, interface, packets));
                                }
                            }
                        });
                    }

                    // 1b. Live log ring-buffer refresh.
                    let cur_log_len = app.log_hub.len();
                    if cur_log_len != app.last_log_len {
                        app.last_log_len = cur_log_len;
                        changed = true;
                    }

                    // 2. Pending breakpoints refresh.
                    let bp_list = app.breakpoint_hub.list_pending();
                    if bp_list.len() != app.last_bp_count {
                        app.last_bp_count = bp_list.len();
                        if !bp_list.is_empty() {
                            app.status_banner =
                                crate::i18n::t1("有 {0} 个请求命中断点等待处理", &(bp_list.len()));
                        }
                        app.pending_breakpoints = bp_list;
                        changed = true;
                    }

                    // 3. Apply runtime supervisor message (and revert switch if start failed).
                    if let Some((raw_msg, failed)) = app
                        .proxy_runtime_msg
                        .write()
                        .ok()
                        .and_then(|mut slot| slot.take())
                    {
                        let msg = strip_ansi_codes(&raw_msg);
                        if failed {
                            let lower_msg = msg.to_ascii_lowercase();
                            let is_tun_perm = msg.contains("管理员权限")
                                || lower_msg.contains("operation not permitted")
                                || lower_msg.contains("permission denied");
                            app.config.proxy_enabled = false;
                            app.proxy_started_at = None;
                            app.egress_socks_enabled
                                .store(false, std::sync::atomic::Ordering::Relaxed);
                            app.has_conn_baseline = false;
                            app.utun_sniffer_active = false;
                            app.utun_sniffer_iface.clear();
                            app.last_reloaded_json.clear();
                            if is_tun_perm
                                && matches!(
                                    app.config.inbound_mode,
                                    InboundMode::Tun | InboundMode::Mixed
                                )
                            {
                                app.config.inbound_mode = InboundMode::SystemProxy;
                            }
                            if app.system_proxy_applied {
                                app.system_proxy_applied = false;
                                sync_sys_proxy_lockfile(&app.data_dir, false, app.config.mixed_port);
                            }
                            let port = app.config.mixed_port;
                            let bypass = app.config.system_proxy_bypass.clone();
                            app.tokio_rt.spawn_blocking(move || {
                                let _ = apply_system_proxy_with_bypass("127.0.0.1", port, false, &bypass);
                            });
                            app.log_hub.push("System", LogLevel::Error, msg.clone());
                            app.push_toast(ToastLevel::Error, msg);
                            if is_tun_perm {
                                app.recompile_inner(false);
                            }
                        } else {
                            if matches!(
                                app.config.inbound_mode,
                                InboundMode::SystemProxy | InboundMode::Mixed
                            ) && is_system_proxy_enabled_for("127.0.0.1", app.config.mixed_port)
                            {
                                app.system_proxy_applied = true;
                                sync_sys_proxy_lockfile(&app.data_dir, true, app.config.mixed_port);
                            }
                            app.log_hub.push("System", LogLevel::Info, msg.clone());
                            app.push_toast(ToastLevel::Success, msg);
                        }
                        changed = true;
                    }

                    // 3b. Drain live sing-box watchdog health check.
                    if let Some((running, err_opt)) = app
                        .watchdog_slot
                        .write()
                        .ok()
                        .and_then(|mut slot| slot.take())
                    {
                        if !running && app.config.proxy_enabled {
                            let err_msg = strip_ansi_codes(
                                &err_opt
                                    .unwrap_or_else(|| crate::i18n::t("sing-box 进程已意外终止").into()),
                            );
                            app.config.proxy_enabled = false;
                            app.proxy_started_at = None;
                            app.egress_socks_enabled
                                .store(false, std::sync::atomic::Ordering::Relaxed);
                            app.active_connections.clear();
                            app.has_conn_baseline = false;
                            app.utun_sniffer_active = false;
                            app.utun_sniffer_iface.clear();
                            app.up_speed_bps = 0;
                            app.down_speed_bps = 0;
                            if app.system_proxy_applied {
                                app.system_proxy_applied = false;
                                sync_sys_proxy_lockfile(&app.data_dir, false, app.config.mixed_port);
                                let port = app.config.mixed_port;
                                let bypass = app.config.system_proxy_bypass.clone();
                                app.tokio_rt.spawn_blocking(move || {
                                    let _ = apply_system_proxy_with_bypass("127.0.0.1", port, false, &bypass);
                                });
                            }
                            app.log_hub.push("System", LogLevel::Error, err_msg.clone());
                            app.push_toast(ToastLevel::Error, crate::i18n::t1("核心已停止: {0}", &(err_msg)));
                            app.recompile_inner(false);
                            changed = true;
                        }
                    }

                    // 3c. Drain full-chain self-check results.
                    if let Some(items) = app
                        .self_check_slot
                        .write()
                        .ok()
                        .and_then(|mut slot| slot.take())
                    {
                        app.self_check_running = false;
                        let ok_cnt = items.iter().filter(|i| i.ok).count();
                        let total = items.len();
                        app.self_check_items = items;
                        app.push_toast(
                            if ok_cnt == total {
                                ToastLevel::Success
                            } else {
                                ToastLevel::Warn
                            },
                            crate::i18n::t2("全链路自检完成: {0}/{1} 项正常", &(ok_cnt), &(total)),
                        );
                        changed = true;
                    }

                    // 4. Apply OS action result (CA install / Daemon install / system proxy toggle).
                    if let Some((msg, is_ca_update)) = app
                        .os_action_result
                        .write()
                        .ok()
                        .and_then(|mut slot| slot.take())
                    {
                        if is_ca_update {
                            app.ca_trusted = is_ca_trusted();
                            app.daemon_installed = is_daemon_installed();
                            app.gateway_enabled = is_ip_forwarding_enabled();
                        }
                        app.log_hub.push("System", LogLevel::Info, msg.clone());
                        app.status_banner = msg;
                        changed = true;
                    }

                    // 4b. Apply network diagnostics result.
                    if let Some(report) = app
                        .diag_result_slot
                        .write()
                        .ok()
                        .and_then(|mut slot| slot.take())
                    {
                        app.diag_running = false;
                        app.diag_output = report;
                        app.status_banner = crate::i18n::t("网络诊断完成").into();
                        changed = true;
                    }

                    // 4b2. Drain Swiss Army Knife Toolkit async slots.
                    if let Some((ports, ifaces, rt, checks)) = app
                        .radar_slot
                        .write()
                        .ok()
                        .and_then(|mut s| s.take())
                    {
                        app.radar_loading = false;
                        app.listening_ports = ports;
                        app.net_interfaces = ifaces;
                        app.routing_table = rt;
                        app.conflict_checks = checks;
                        app.status_banner = crate::i18n::t2("网络雷达已刷新: {0} 个监听端口 · {1} 个网卡接口", &(app.listening_ports.len()), &(app.net_interfaces.len()));
                        changed = true;
                    }
                    if let Some(report) = app
                        .dns_lab_slot
                        .write()
                        .ok()
                        .and_then(|mut s| s.take())
                    {
                        app.dns_lab_running = false;
                        app.dns_lab_report = Some(report);
                        app.status_banner = crate::i18n::t("多源并行 DNS 对比完成").into();
                        changed = true;
                    }
                    if let Some(res) = app
                        .tls_slot
                        .write()
                        .ok()
                        .and_then(|mut s| s.take())
                    {
                        app.tls_running = false;
                        app.tls_result = Some(res);
                        app.status_banner = crate::i18n::t("TLS 深度体检完成").into();
                        changed = true;
                    }
                    if let Some(res) = app
                        .scan_slot
                        .write()
                        .ok()
                        .and_then(|mut s| s.take())
                    {
                        app.scan_running = false;
                        app.status_banner = crate::i18n::t1("端口扫描完成：发现 {0} 个开放端口", &(res.len()));
                        app.scan_results = res;
                        changed = true;
                    }
                    if let Some(out) = app
                        .trace_slot
                        .write()
                        .ok()
                        .and_then(|mut s| s.take())
                    {
                        app.trace_running = false;
                        app.trace_output = out;
                        app.status_banner = crate::i18n::t("路由追踪完成").into();
                        changed = true;
                    }
                    if let Some(res) = app
                        .sock_slot
                        .write()
                        .ok()
                        .and_then(|mut s| s.take())
                    {
                        app.sock_running = false;
                        app.sock_output = match res {
                            Ok(r) => format!(
                                "发送 {} B · 接收 {} B · 耗时 {} ms\n\n=== TEXT ===\n{}\n\n=== HEX ===\n{}",
                                r.sent_bytes,
                                r.received_bytes,
                                r.latency_ms,
                                r.response_text,
                                r.response_hex
                            ),
                            Err(e) => crate::i18n::t1("Socket 错误: {0}", &(e)),
                        };
                        app.status_banner = crate::i18n::t("Socket 通信完成").into();
                        changed = true;
                    }
                    if let Some(res) = app
                        .rep_slot
                        .write()
                        .ok()
                        .and_then(|mut s| s.take())
                    {
                        app.rep_running = false;
                        if let Ok(ref ok_r) = res {
                            if let Some(Ok(ref prev)) = app.rep_response {
                                app.rep_prev_body = Some(prev.body.clone());
                            }
                            app.status_banner = crate::i18n::t3("Repeater 响应: HTTP {0} · {1} ms · {2} B", &(ok_r.status), &(ok_r.duration_ms), &(ok_r.size_bytes));
                        } else if let Err(ref e) = res {
                            app.status_banner = crate::i18n::t1("Repeater 请求失败: {0}", &(e));
                        }
                        app.rep_response = Some(res);
                        changed = true;
                    }
                    if app.tick_counter % 4 == 0 && !app.active_forwards.is_empty() {
                        app.active_forwards = app.port_forward_mgr.list();
                        if app.active_tab == ActiveTab::Toolkit {
                            changed = true;
                        }
                    }

                    // 4c. Poll native macOS top menu bar actions.
                    let mb_actions = app
                        .menubar
                        .as_ref()
                        .map(|m| m.poll())
                        .unwrap_or_default();
                    for act in mb_actions {
                        match act {
                            MenuBarAction::TogglePopover { anchor_x, anchor_y } => {
                                if let Some(shared) = cx.try_global::<crate::SharedAppState>() {
                                    let ent = shared.0.clone();
                                    crate::popover::toggle_tray_popover(
                                        cx, ent, anchor_x, anchor_y,
                                    );
                                }
                            }
                            MenuBarAction::ShowWindow => {
                                if cx.windows().is_empty() {
                                    if let Some(shared) = cx.try_global::<crate::SharedAppState>() {
                                        let ent = shared.0.clone();
                                        crate::open_main_window(cx, ent);
                                    }
                                } else {
                                    cx.activate(true);
                                }
                            }
                            MenuBarAction::ToggleProxy => {
                                app.toggle_proxy();
                                changed = true;
                            }
                            MenuBarAction::ToggleMitm => {
                                app.toggle_mitm();
                                changed = true;
                            }
                            MenuBarAction::SetMode(m) => {
                                app.set_mode(m);
                                changed = true;
                            }
                            MenuBarAction::ToggleTheme => {
                                app.toggle_theme();
                                changed = true;
                            }
                            MenuBarAction::Quit => {
                                cx.quit();
                            }
                        }
                    }

                    // 4d. Refresh live macOS menu bar SF Symbol & fixed-width monospace speed readout every 1s.
                    if app.tick_counter % 4 == 0 {
                        if let Some(mb) = &app.menubar {
                            let show_speed = app.config.ui.show_menubar_speed;
                            let speed = if show_speed && app.config.proxy_enabled {
                                format!(
                                    "↓{} ↑{}",
                                    format_compact_rate(app.down_speed_bps),
                                    format_compact_rate(app.up_speed_bps)
                                )
                            } else {
                                String::new()
                            };
                            mb.update(
                                &speed,
                                app.config.proxy_enabled,
                                app.mitm_handle.is_some(),
                                app.config.mode,
                                app.config.theme_light,
                                show_speed,
                            );
                        }
                    }

                    // 4e. Auto-recheck exit IP shortly after switching node/mode while viewing Overview / Exit Lab.
                    if let Some(due) = app.pending_exit_recheck_at {
                        if Instant::now() >= due {
                            app.pending_exit_recheck_at = None;
                            if app.config.proxy_enabled {
                                match app.active_tab {
                                    ActiveTab::ExitLab => app.run_full_exit_check(),
                                    ActiveTab::Overview => app.run_exit_ip_check(),
                                    _ => {}
                                }
                            }
                            changed = true;
                        }
                    }

                    // 5. Apply async TCP latency results; only clear testing_latency once batch completes.
                    let drained: Vec<(String, Option<u32>)> = app
                        .latency_results
                        .write()
                        .map(|mut map| map.drain().collect())
                        .unwrap_or_default();
                    let batch_done = app
                        .latency_done
                        .swap(false, std::sync::atomic::Ordering::Relaxed);
                    if !drained.is_empty() {
                        for (node_id, lat) in drained {
                            if let Some(node) = app.config.nodes.iter_mut().find(|n| n.id == node_id)
                            {
                                node.latency_ms = lat;
                            }
                        }
                        changed = true;
                    }
                    if batch_done {
                        app.testing_latency = false;
                        let mut ok_cnt = 0usize;
                        let mut timeout_cnt = 0usize;
                        for nid in app.latency_test_ids.drain(..) {
                            if let Some(n) = app.config.nodes.iter().find(|n| n.id == nid) {
                                if n.latency_ms.is_some() {
                                    ok_cnt += 1;
                                } else {
                                    timeout_cnt += 1;
                                }
                            }
                        }
                        let skipped = std::mem::take(&mut app.latency_skipped_count);
                        let summary = if skipped > 0 {
                            crate::i18n::t3("测速完成：{0} 个可用 / {1} 个超时（已跳过 {2} 个不兼容节点）", &(ok_cnt), &(timeout_cnt), &(skipped))
                        } else {
                            crate::i18n::t2("测速完成：{0} 个可用 / {1} 个超时", &(ok_cnt), &(timeout_cnt))
                        };
                        app.status_banner = summary.clone();
                        app.push_toast(
                            if ok_cnt > 0 { ToastLevel::Success } else { ToastLevel::Warn },
                            summary,
                        );
                        app.recompile();
                        changed = true;
                    }

                    // 6. Apply async subscription fetch result.
                    if let Some((url, outcome)) = app
                        .sub_fetch_result
                        .write()
                        .ok()
                        .and_then(|mut slot| slot.take())
                    {
                        app.fetching_sub = false;
                        match outcome {
                            Ok(fetched) => {
                                let ok = app.merge_subscription_payload(
                                    &fetched.body,
                                    Some((url, fetched.clone())),
                                );
                                if ok {
                                    app.sub_url_input.update(cx, |tf, cx| tf.clear(cx));
                                }
                            }
                            Err(err) => {
                                let msg = crate::i18n::t1("订阅拉取失败: {0}", &(err));
                                app.log_hub.push("System", LogLevel::Error, msg.clone());
                                app.sub_last_feedback = Some((msg.clone(), true));
                                app.status_banner = msg;
                            }
                        }
                        if let Some(next_id) = app.pending_sub_refresh_ids.pop_front() {
                            app.refresh_subscription_inner(&next_id, false);
                        }
                        changed = true;
                    }

                    // 6b. Apply async remote .sgmodule + script-path fetch result.
                    if let Some(outcome) = app
                        .sgmodule_fetch_result
                        .write()
                        .ok()
                        .and_then(|mut slot| slot.take())
                    {
                        app.fetching_sgmodule = false;
                        match outcome {
                            Ok(module) => {
                                let mname = module.name.clone();
                                app.log_hub.push(
                                    "System",
                                    LogLevel::Info,
                                    crate::i18n::tf(
                                        "远程 .sgmodule 已导入 [{0}] (规则 {1} / 改写 {2} / 定时脚本 {3})",
                                        &[
                                            &mname,
                                            &module.rules.len().to_string(),
                                            &module.rewrite_rules.len().to_string(),
                                            &module.cron_scripts.len().to_string(),
                                        ],
                                    ),
                                );
                                app.config.modules.insert(0, module);
                                app.status_banner = crate::i18n::t1("已导入远程 Surge 模块: {0}", &(mname));
                                app.recompile();
                            }
                            Err(err) => {
                                app.status_banner = crate::i18n::t1("远程模块导入失败: {0}", &(err));
                            }
                        }
                        changed = true;
                    }

                    // 6c. Drain Cron JS execution results.
                    let cron_updates: Vec<(String, String, String)> = app
                        .cron_result_slot
                        .write()
                        .map(|mut v| v.drain(..).collect())
                        .unwrap_or_default();
                    if !cron_updates.is_empty() {
                        for (cid, ts, output) in cron_updates {
                            if let Some(c) = app.config.cron_scripts.iter_mut().find(|c| c.id == cid)
                            {
                                c.last_run = ts;
                                c.last_output = output;
                            }
                        }
                        let _ = app.profile_store.save_profile(
                            &app.data_dir,
                            &app.profile_store.active_id,
                            &app.config,
                        );
                        changed = true;
                    }

                    // 6d. Per-script Cron scheduler (config + enabled modules) & subscription auto-update check.
                    if app.tick_counter % 40 == 0 {
                        let now = Instant::now();
                        let mut due_ids = Vec::new();
                        for c in app.config.cron_scripts.iter().filter(|c| c.enabled && !c.script.trim().is_empty()) {
                            let iv = Duration::from_secs(c.interval_secs.max(30));
                            let ready = app
                                .cron_last_instant
                                .get(&c.id)
                                .map(|last| now.duration_since(*last) >= iv)
                                .unwrap_or(true);
                            if ready {
                                due_ids.push(c.id.clone());
                            }
                        }
                        for m in app.config.modules.iter().filter(|m| m.enabled) {
                            for c in m.cron_scripts.iter().filter(|c| c.enabled && !c.script.trim().is_empty()) {
                                let iv = Duration::from_secs(c.interval_secs.max(30));
                                let ready = app
                                    .cron_last_instant
                                    .get(&c.id)
                                    .map(|last| now.duration_since(*last) >= iv)
                                    .unwrap_or(true);
                                if ready {
                                    due_ids.push(c.id.clone());
                                }
                            }
                        }
                        for cid in due_ids {
                            app.cron_last_instant.insert(cid.clone(), now);
                            app.run_cron_script_now(&cid);
                        }
                    }

                    // 6e. Auto-refresh subscriptions when `update_interval_hours` elapses.
                    if app.tick_counter % 240 == 0 && !app.fetching_sub {
                        let now_unix = chrono::Utc::now().timestamp().max(0) as u64;
                        let due_subs: Vec<String> = app
                            .config
                            .subscriptions
                            .iter()
                            .filter(|s| s.update_interval_hours > 0)
                            .filter(|s| {
                                let elapsed = now_unix.saturating_sub(s.last_updated_unix);
                                s.last_updated_unix == 0 || elapsed >= s.update_interval_hours * 3600
                            })
                            .map(|s| s.id.clone())
                            .collect();
                        if !due_subs.is_empty() {
                            app.log_hub.push(
                                "System",
                                LogLevel::Info,
                                crate::i18n::t1("触发 {0} 个订阅源定时自动更新", &(due_subs.len())),
                            );
                            let mut q: std::collections::VecDeque<String> = due_subs.into_iter().collect();
                            if let Some(first) = q.pop_front() {
                                app.pending_sub_refresh_ids = q;
                                app.refresh_subscription_inner(&first, false);
                            }
                        }
                    }

                    // 6f. Drain Exit IP check & live Clash API policy group `now` state.
                    if let Some(info) = app
                        .exit_ip_slot
                        .write()
                        .ok()
                        .and_then(|mut s| s.take())
                    {
                        app.checking_exit_ip = false;
                        app.status_banner = crate::i18n::t2("出口 IP 检测完成: 直连 {0} / 代理 {1}", &(info.direct_ip), &(info.proxy_ip));
                        app.exit_ip_info = Some(info);
                        changed = true;
                    }
                    if let Some(rep) = app
                        .full_exit_slot
                        .write()
                        .ok()
                        .and_then(|mut s| s.take())
                    {
                        app.full_exit_running = false;
                        app.status_banner = crate::i18n::t2("全链路出口检测完成: 直连 {0} / 代理 {1}", &(rep.direct.ip), &(rep.proxy.ip));
                        app.full_exit_report = Some(rep);
                        changed = true;
                    }
                    if let Some(list) = app
                        .split_matrix_slot
                        .write()
                        .ok()
                        .and_then(|mut s| s.take())
                    {
                        app.split_matrix_running = false;
                        let ok_n = list.iter().filter(|x| x.ok).count();
                        app.status_banner = crate::i18n::t2("分流验证完成: {0}/{1} 可达", &(ok_n), &(list.len()));
                        app.split_matrix_results = list;
                        changed = true;
                    }
                    if let Some(sp) = app
                        .speed_test_slot
                        .write()
                        .ok()
                        .and_then(|mut s| s.take())
                    {
                        app.speed_test_running = false;
                        if let Some(ref e) = sp.error {
                            app.status_banner = crate::i18n::t1("带宽测速失败: {0}", &(e));
                        } else {
                            app.status_banner = crate::i18n::t2("带宽测速完成: {0} Mbps ({1} MB/s)", &(format!("{:.1}", sp.throughput_mbps)), &(format!("{:.2}", sp.throughput_mb_s)));
                        }
                        app.speed_test_result = Some(sp);
                        changed = true;
                    }
                    // 6g. Drain v1.1.0 background task results.
                    if let Some(rep) = app.unlock_slot.write().ok().and_then(|mut s| s.take()) {
                        app.unlock_running = false;
                        let ok_n = rep.results.iter().filter(|r| r.status == netprism_mitm::UnlockStatus::Unlocked).count();
                        app.push_toast(
                            ToastLevel::Success,
                            crate::i18n::t2("AI / 流媒体解锁检测完成：{0}/{1} 项解锁", &(ok_n), &(rep.results.len())),
                        );
                        app.unlock_report = Some(rep);
                        changed = true;
                    }
                    if let Some(rep) = app.mtr_slot.write().ok().and_then(|mut s| s.take()) {
                        app.mtr_running = false;
                        app.push_toast(
                            ToastLevel::Info,
                            crate::i18n::t3(
                                "MTR 检测完成：{0} (丢包 {1}% · {2} 跳)",
                                &rep.target,
                                &format!("{:.0}", rep.loss_pct),
                                &rep.hops.len(),
                            ),
                        );
                        app.mtr_report = Some(rep);
                        changed = true;
                    }
                    if let Some(res) = app.waterfall_slot.write().ok().and_then(|mut s| s.take()) {
                        app.waterfall_running = false;
                        app.waterfall_report = Some(res);
                        app.status_banner = crate::i18n::t("HTTP 耗时瀑布与安全头审计完成").into();
                        changed = true;
                    }
                    if let Some(res) = app.bench_slot.write().ok().and_then(|mut s| s.take()) {
                        app.bench_running = false;
                        app.bench_report = Some(res);
                        app.status_banner = crate::i18n::t("HTTP 并发压测完成").into();
                        changed = true;
                    }
                    if let Some((ok_cnt, failed)) = app.ruleset_sync_slot.write().ok().and_then(|mut s| s.take()) {
                        app.ruleset_syncing = false;
                        if ok_cnt > 0 {
                            app.config.ruleset_last_synced =
                                Some(chrono::Local::now().format("%m-%d %H:%M").to_string());
                            app.push_toast(
                                ToastLevel::Success,
                                format!("已从 GitHub 同步 {} 个最新 .srs 规则集{}", ok_cnt, if failed.is_empty() { String::new() } else { format!("（{} 个失败）", failed.len()) }),
                            );
                            app.recompile();
                        } else {
                            app.push_toast(
                                ToastLevel::Warn,
                                "GitHub 规则库同步失败，当前继续使用内置离线规则",
                            );
                        }
                        changed = true;
                    }
                    if let Some((node_tag, res)) = app.ip_intel_slot.write().ok().and_then(|mut s| s.take()) {
                        app.ip_intel_running = false;
                        match res {
                            Ok(intel) => {
                                if let Some(node) = app.config.nodes.iter_mut().find(|n| n.tag == node_tag) {
                                    node.ip_type = Some(intel.ip_type.clone());
                                    node.isp_org = Some(intel.isp_org.clone());
                                    if !intel.country_code.is_empty() {
                                        node.exit_country = Some(intel.country_code.clone());
                                    }
                                }
                                app.push_toast(
                                    ToastLevel::Success,
                                    format!("{} · {} · {} ({})", node_tag, intel.ip_type, intel.isp_org, intel.country_code),
                                );
                                app.recompile_inner(false);
                            }
                            Err(e) => {
                                app.push_toast(ToastLevel::Error, format!("IP 类型检测失败: {}", e));
                            }
                        }
                        changed = true;
                    }
                    if let Some(res) = app.rdap_slot.write().ok().and_then(|mut s| s.take()) {
                        app.rdap_running = false;
                        app.rdap_result = Some(res);
                        app.status_banner = crate::i18n::t("RDAP / WHOIS 查询完成").into();
                        changed = true;
                    }
                    if let Some(hosts) = app.lan_scan_slot.write().ok().and_then(|mut s| s.take()) {
                        app.lan_scanning = false;
                        app.status_banner = crate::i18n::t1("局域网发现完成：找到 {0} 台活跃设备", &(hosts.len()));
                        app.lan_hosts = hosts;
                        changed = true;
                    }
                    if let Some(res) = app.ws_connect_slot.write().ok().and_then(|mut s| s.take()) {
                        app.ws_connecting = false;
                        match res {
                            Ok(h) => {
                                app.ws_handle = Some(h);
                                app.push_toast(ToastLevel::Success, crate::i18n::t("WebSocket 已连接"));
                            }
                            Err(e) => {
                                app.push_toast(ToastLevel::Error, crate::i18n::t1("WS 连接失败: {0}", &(e)));
                            }
                        }
                        changed = true;
                    }
                    if let Some(res) = app.sse_connect_slot.write().ok().and_then(|mut s| s.take()) {
                        app.sse_connecting = false;
                        match res {
                            Ok(h) => {
                                app.sse_handle = Some(h);
                                app.push_toast(ToastLevel::Success, crate::i18n::t("SSE 流监听已建立"));
                            }
                            Err(e) => {
                                app.push_toast(ToastLevel::Error, crate::i18n::t1("SSE 连接失败: {0}", &(e)));
                            }
                        }
                        changed = true;
                    }
                    if app.ws_handle.is_some()
                        || app.sse_handle.is_some()
                        || app.local_srv_handle.is_some()
                    {
                        changed = true;
                    }
                    if let Some(gmap) = app
                        .group_now_slot
                        .write()
                        .ok()
                        .and_then(|mut s| s.take())
                    {
                        if app.live_group_now != gmap {
                            app.live_group_now = gmap;
                            changed = true;
                        }
                    }

                    // 7. Apply Clash API active connections snapshot.
                    if let Some(s) = app
                        .conn_snapshot_slot
                        .write()
                        .ok()
                        .and_then(|mut slot| slot.take())
                    {
                        if app.has_conn_baseline {
                            app.up_speed_bps = s.upload_total.saturating_sub(app.total_up_bytes);
                            app.down_speed_bps =
                                s.download_total.saturating_sub(app.total_down_bytes);
                        } else {
                            app.up_speed_bps = 0;
                            app.down_speed_bps = 0;
                            app.has_conn_baseline = true;
                        }
                        app.total_up_bytes = s.upload_total;
                        app.total_down_bytes = s.download_total;

                        // Always update per-app/host/outbound analytics, rule hits & closed history.
                        {
                            let new_ids: std::collections::HashSet<&str> =
                                s.connections.iter().map(|c| c.id.as_str()).collect();
                            let closed_at = chrono::Local::now().format("%H:%M:%S").to_string();
                            for old_c in app.active_connections.iter() {
                                if !new_ids.contains(old_c.id.as_str()) {
                                    app.closed_connections.push_front(ClosedConnection {
                                        conn: old_c.clone(),
                                        closed_at: closed_at.clone(),
                                    });
                                    while app.closed_connections.len() > 400 {
                                        app.closed_connections.pop_back();
                                    }
                                    app.analytics_conn_bytes.remove(&old_c.id);
                                }
                            }
                            for c in &s.connections {
                                let prev = app.analytics_conn_bytes.get(&c.id).copied();
                                let is_new = prev.is_none();
                                let up_d = prev
                                    .map(|(pu, _)| c.upload_bytes.saturating_sub(pu))
                                    .unwrap_or(c.upload_bytes);
                                let down_d = prev
                                    .map(|(_, pd)| c.download_bytes.saturating_sub(pd))
                                    .unwrap_or(c.download_bytes);
                                app.analytics_conn_bytes
                                    .insert(c.id.clone(), (c.upload_bytes, c.download_bytes));

                                let proc_key = if c.process.trim().is_empty() {
                                    crate::i18n::t("未知进程").to_string()
                                } else {
                                    c.process.clone()
                                };
                                let pe = app.traffic_by_process.entry(proc_key).or_insert((0, 0, 0));
                                pe.0 = pe.0.saturating_add(up_d);
                                pe.1 = pe.1.saturating_add(down_d);
                                if is_new {
                                    pe.2 = pe.2.saturating_add(1);
                                }

                                let host_key = if c.host.trim().is_empty() {
                                    c.destination_ip.clone()
                                } else {
                                    c.host.clone()
                                };
                                if !host_key.is_empty() {
                                    let he = app.traffic_by_host.entry(host_key).or_insert((0, 0, 0));
                                    he.0 = he.0.saturating_add(up_d);
                                    he.1 = he.1.saturating_add(down_d);
                                    if is_new {
                                        he.2 = he.2.saturating_add(1);
                                    }
                                }

                                let out_key = c
                                    .chains
                                    .last()
                                    .cloned()
                                    .unwrap_or_else(|| "DIRECT".into());
                                let oe = app.traffic_by_outbound.entry(out_key).or_insert((0, 0, 0));
                                oe.0 = oe.0.saturating_add(up_d);
                                oe.1 = oe.1.saturating_add(down_d);
                                if is_new {
                                    oe.2 = oe.2.saturating_add(1);
                                }

                                if is_new && !c.rule.trim().is_empty() {
                                    let rkey = c.rule.trim().to_ascii_lowercase();
                                    *app.rule_hit_counts.entry(rkey).or_insert(0) += 1;
                                }
                            }
                        }
                        // Mirror live non-HTTP/TUN TCP & UDP connections into CaptureStore & Wireshark PacketStore.
                        if app.config.proxy_enabled && !s.connections.is_empty() {
                            if let Ok(mut st) = app.capture_store.write() {
                                for c in &s.connections {
                                    let port_u16 = c.port.parse::<u16>().unwrap_or(0);
                                    let proto = if c.network.eq_ignore_ascii_case("UDP") {
                                        if port_u16 == 53 {
                                            CaptureProtocol::Dns
                                        } else {
                                            CaptureProtocol::Udp
                                        }
                                    } else {
                                        CaptureProtocol::Tcp
                                    };
                                    let rule_desc = if c.chains.is_empty() {
                                        c.rule.clone()
                                    } else {
                                        format!("{} → {}", c.rule, c.chains.join("/"))
                                    };
                                    st.upsert_external_flow(
                                        &c.id,
                                        proto,
                                        c.host.clone(),
                                        port_u16,
                                        (!c.process.is_empty()).then_some(c.process.clone()),
                                        rule_desc,
                                        c.upload_bytes as usize,
                                        c.download_bytes as usize,
                                    );
                                }
                            }

                            // When kernel utun sniffer is NOT active (e.g. non-root mode), synthesize
                            // real Wireshark packet records for every new flow or byte delta so users
                            // still see EVERY app's traffic, remote domain, IP:port & rule live!
                            if !app.utun_sniffer_active && !app.wireshark_paused {
                                let mut seen_ids = std::collections::HashSet::new();
                                if let Ok(mut ps) = app.packet_store.write() {
                                    for c in &s.connections {
                                        seen_ids.insert(c.id.clone());
                                        let prev = app.last_conn_bytes.get(&c.id).copied();
                                        let changed_bytes = match prev {
                                            None => true,
                                            Some((pu, pd)) => {
                                                c.upload_bytes > pu || c.download_bytes > pd
                                            }
                                        };
                                        let up_delta = prev
                                            .map(|(pu, _)| c.upload_bytes.saturating_sub(pu))
                                            .unwrap_or(c.upload_bytes);
                                        let down_delta = prev
                                            .map(|(_, pd)| c.download_bytes.saturating_sub(pd))
                                            .unwrap_or(c.download_bytes);
                                        app.last_conn_bytes
                                            .insert(c.id.clone(), (c.upload_bytes, c.download_bytes));
                                        if !changed_bytes {
                                            continue;
                                        }
                                        let port_u16 = c.port.parse::<u16>().unwrap_or(0);
                                        let is_udp = c.network.eq_ignore_ascii_case("UDP");
                                        let l4 = if is_udp { "UDP" } else { "TCP" };
                                        let app_proto = if is_udp {
                                            if port_u16 == 53 {
                                                "DNS"
                                            } else if port_u16 == 443 {
                                                "QUIC"
                                            } else {
                                                "UDP"
                                            }
                                        } else if port_u16 == 443 {
                                            "TLS"
                                        } else if port_u16 == 80 {
                                            "HTTP"
                                        } else if port_u16 == 22 {
                                            "SSH"
                                        } else {
                                            "TCP"
                                        };
                                        let rule_desc = if c.chains.is_empty() {
                                            c.rule.clone()
                                        } else {
                                            format!("{} → {}", c.rule, c.chains.join("/"))
                                        };
                                        let dst_ip = if !c.destination_ip.is_empty() {
                                            c.destination_ip.clone()
                                        } else {
                                            c.host.clone()
                                        };
                                        let info = format!(
                                            "{} → {} [↑{} ↓{}]",
                                            if c.source_port > 0 {
                                                c.source_port.to_string()
                                            } else {
                                                "local".into()
                                            },
                                            port_u16,
                                            crate::clash_api::format_bytes(up_delta),
                                            crate::clash_api::format_bytes(down_delta)
                                        );
                                        let pkt = build_synthetic_packet(
                                            "Proxy Flow",
                                            &c.process,
                                            &c.process_path,
                                            &c.source_ip,
                                            c.source_port,
                                            &dst_ip,
                                            port_u16,
                                            &c.host,
                                            l4,
                                            app_proto,
                                            &rule_desc,
                                            &info,
                                            c.host.as_bytes(),
                                            (up_delta + down_delta).max(60) as usize,
                                        );
                                        ps.push(pkt);
                                    }
                                }
                                app.last_conn_bytes.retain(|k, _| seen_ids.contains(k));
                            }
                        }
                        app.active_connections = s.connections;
                        changed = true;
                    }

                    // 8. Push throughput waveform sample every 500ms (Clash API + MITM bytes delta).
                    if app.tick_counter % 2 == 0 {
                        let mitm_bytes: u64 = app
                            .capture_store
                            .read()
                            .map(|s| {
                                s.entries()
                                    .iter()
                                    .map(|e| (e.req_body_len + e.resp_body_len) as u64)
                                    .sum()
                            })
                            .unwrap_or(0);
                        let mitm_delta_bps =
                            mitm_bytes.saturating_sub(app.last_mitm_bytes) * 2;
                        app.last_mitm_bytes = mitm_bytes;

                        let up = app.up_speed_bps;
                        let down = app.down_speed_bps.saturating_add(mitm_delta_bps);
                        app.traffic_history.push(up, down);
                        if matches!(app.active_tab, ActiveTab::Overview | ActiveTab::Activity) {
                            changed = true;
                        }
                    }

                    // Poll Clash API every 1s when proxy is enabled (+ 2s watchdog health check).
                    if app.config.proxy_enabled && app.tick_counter % 4 == 0 {
                        let addr = app.clash_controller_addr();
                        let slot = Arc::clone(&app.conn_snapshot_slot);
                        let poll_groups = app.tick_counter % 12 == 0;
                        let gslot = Arc::clone(&app.group_now_slot);
                        let run_watchdog = app.tick_counter % 8 == 0
                            && app
                                .proxy_started_at
                                .map(|t| t.elapsed() > Duration::from_secs(2))
                                .unwrap_or(false);
                        let wslot = Arc::clone(&app.watchdog_slot);
                        let sup_w = Arc::clone(&app.supervisor);
                        app.tokio_rt.spawn(async move {
                            if let Ok(snap) = fetch_connections(&addr).await {
                                if let Ok(mut g) = slot.write() {
                                    *g = Some(snap);
                                }
                            }
                            if poll_groups {
                                if let Ok(gmap) = fetch_proxy_group_now(&addr).await {
                                    if let Ok(mut g) = gslot.write() {
                                        *g = Some(gmap);
                                    }
                                }
                            }
                            if run_watchdog {
                                if DaemonClient::is_available() {
                                    if let Ok(DaemonResponse::Status(st)) =
                                        DaemonClient::send(&DaemonRequest::Status).await
                                    {
                                        if let Ok(mut g) = wslot.write() {
                                            *g = Some((st.running, st.last_error));
                                        }
                                    }
                                } else {
                                    let st = sup_w.lock().await.status();
                                    if let Ok(mut g) = wslot.write() {
                                        *g = Some((st.running, st.last_error));
                                    }
                                }
                            }
                        });
                    }

                    if changed {
                        cx.notify();
                    }
                });
                if keep_going.is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    pub fn recompile(&mut self) {
        self.recompile_inner(true);
    }

    /// Single effective compilation path used by both `recompile()` and `toggle_proxy()`.
    fn compile_effective_config(&mut self) -> (serde_json::Value, String) {
        let cache_db = self.data_dir.join("sing-box-cache.db");
        let ruleset_dir = self.data_dir.join("rule-sets");
        let mut val = SingBoxCompiler::compile_with_ruleset_dir(
            &self.config,
            Some(&cache_db),
            Some(&ruleset_dir),
        );
        let base_json = serde_json::to_string_pretty(&val).unwrap_or_default();
        if self.config.override_enabled && !self.config.override_script.trim().is_empty() {
            match apply_profile_override_script(&base_json, &self.config.override_script) {
                Ok(overridden) => {
                    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&overridden) {
                        val = parsed;
                        self.override_last_error = None;
                        return (val, overridden);
                    } else {
                        let msg = crate::i18n::t("覆写脚本输出不是有效 JSON").to_string();
                        self.override_last_error = Some(msg.clone());
                        self.push_toast(ToastLevel::Error, msg);
                    }
                }
                Err(err) => {
                    self.override_last_error = Some(err.clone());
                    self.push_toast(ToastLevel::Error, crate::i18n::t1("覆写脚本错误: {0}", &(err)));
                }
            }
        } else {
            self.override_last_error = None;
        }
        (val, base_json)
    }

    fn recompile_inner(&mut self, allow_hot_reload: bool) {
        let (val, compiled_str) = self.compile_effective_config();
        self.compiled_json = compiled_str;

        if let Ok(mut rc) = self.shared_route_config.write() {
            *rc = self.config.clone();
        }

        if let Ok(mut rules) = self.rewrite_rules.write() {
            if self.config.rewrite_enabled {
                let mut merged = self.config.rewrite_rules.clone();
                for m in self.config.modules.iter().filter(|m| m.enabled) {
                    merged.extend(m.rewrite_rules.iter().cloned());
                }
                *rules = merged;
            } else {
                rules.clear();
            }
        }
        if let Ok(mut bps) = self.breakpoint_rules.write() {
            *bps = self.config.breakpoint_rules.clone();
        }
        let _ = self
            .profile_store
            .save_profile(&self.data_dir, &self.profile_store.active_id, &self.config);
        if allow_hot_reload {
            self.hot_reload_proxy_if_running(&val);
        } else {
            self.last_reloaded_json = self.compiled_json.clone();
        }
    }

    /// Hot-reloads `sing-box` whenever compiled routing/TUN/DNS config changes while running.
    fn hot_reload_proxy_if_running(&mut self, compiled_val: &serde_json::Value) {
        if !self.config.proxy_enabled || self.last_reloaded_json.is_empty() {
            return;
        }
        if self.compiled_json == self.last_reloaded_json {
            return;
        }
        self.last_reloaded_json = self.compiled_json.clone();
        let val = compiled_val.clone();
        let sup = Arc::clone(&self.supervisor);
        let msg_slot = Arc::clone(&self.proxy_runtime_msg);
        self.tokio_rt.spawn(async move {
            if DaemonClient::is_available() {
                if let Ok(resp) = DaemonClient::send(&DaemonRequest::Reload {
                    singbox_config: val.clone(),
                })
                .await
                {
                    let (msg, failed) = match resp {
                        DaemonResponse::Ok { message } => (crate::i18n::t1("[热重载] {0}", &(message)), false),
                        DaemonResponse::Error { message } => (crate::i18n::t1("[热重载失败] {0}", &(message)), true),
                        _ => (crate::i18n::t("配置已热重载").into(), false),
                    };
                    if !failed {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        let _ = DaemonClient::send(&DaemonRequest::StartSniff {
                            interface: String::new(),
                        })
                        .await;
                    }
                    if let Ok(mut g) = msg_slot.write() {
                        *g = Some((msg, failed));
                    }
                    return;
                }
            }
            let mut guard = sup.lock().await;
            let (msg, failed) = match guard.reload(&val).await {
                Ok(()) => (crate::i18n::t("sing-box 配置已热重载生效").into(), false),
                Err(e) => (e.to_string(), true),
            };
            if let Ok(mut g) = msg_slot.write() {
                *g = Some((msg, failed));
            }
        });
    }

    // ---- Overlays: Picker, Profile Menu, Context Menu ----

    pub fn open_picker(
        &mut self,
        target: PickerTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.context_menu = None;
        self.show_profile_menu = false;
        self.picker_search_input.update(cx, |tf, cx| tf.clear(cx));
        let fh = self.picker_search_input.read(cx).focus_handle(cx);
        window.focus(&fh, cx);
        self.active_picker = Some(target);
    }

    pub fn apply_picker_choice(&mut self, tag: &str) {
        let Some(target) = self.active_picker.take() else {
            return;
        };
        match target {
            PickerTarget::DefaultOutbound => {
                self.config.default_outbound = tag.to_string();
                self.status_banner = crate::i18n::t1("默认出站已设为: {0}", &(tag));
            }
            PickerTarget::AppRule(id) => {
                if let Some(r) = self.config.app_rules.iter_mut().find(|r| r.id == id) {
                    r.target_outbound = tag.to_string();
                    self.status_banner = format!("{} → {}", r.display_name, tag);
                }
            }
            PickerTarget::RouteRule(id) => {
                if let Some(r) = self.config.route_rules.iter_mut().find(|r| r.id == id) {
                    r.target_outbound = tag.to_string();
                    self.status_banner = format!("{} → {}", r.pattern, tag);
                }
            }
            PickerTarget::NewRuleTarget => {
                self.new_rule_target = tag.to_string();
            }
            PickerTarget::PolicyGroup(gid) => {
                self.select_group_member(&gid, tag);
                return;
            }
        }
        self.recompile();
    }

    pub fn open_context_menu(&mut self, position: Point<Pixels>, target: ContextMenuTarget) {
        self.show_profile_menu = false;
        self.active_picker = None;
        self.context_menu = Some(ContextMenuState { position, target });
    }

    pub fn close_overlays(&mut self) {
        self.active_picker = None;
        self.active_modal = None;
        self.show_profile_menu = false;
        self.context_menu = None;
        self.show_command_palette = false;
        self.follow_stream_packet_id = None;
    }

    /// Layered `Escape`: closes ONLY the topmost active overlay instead of wiping unsaved modal edits.
    pub fn close_topmost_overlay(&mut self) {
        if self.context_menu.take().is_some() {
            return;
        }
        if self.active_picker.take().is_some() {
            return;
        }
        if self.show_command_palette {
            self.show_command_palette = false;
            return;
        }
        if self.show_profile_menu {
            self.show_profile_menu = false;
            return;
        }
        if self.active_modal.take().is_some() {
            return;
        }
        self.follow_stream_packet_id = None;
    }

    pub fn toggle_command_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.show_command_palette = !self.show_command_palette;
        if self.show_command_palette {
            self.active_picker = None;
            self.active_modal = None;
            self.show_profile_menu = false;
            self.context_menu = None;
            self.cmd_palette_selected = 0;
            self.cmd_palette_input.update(cx, |tf, cx| tf.clear(cx));
            let fh = self.cmd_palette_input.read(cx).focus_handle(cx);
            window.focus(&fh, cx);
        }
    }

    // ---- Zero-Friction TUN & Terminal Proxy Helper ----

    pub fn toggle_tun_bypass_sniff(&mut self) {
        self.config.tun.bypass_sniff_server_first = !self.config.tun.bypass_sniff_server_first;
        self.status_banner = if self.config.tun.bypass_sniff_server_first {
            crate::i18n::t("已开启防死锁保护：Termius/SSH/MySQL/Redis 免 Sniff").into()
        } else {
            crate::i18n::t("已关闭服务端先发包协议免 Sniff 保护").into()
        };
        self.recompile();
    }

    pub fn toggle_tun_private_direct(&mut self) {
        self.config.tun.direct_private_ip = !self.config.tun.direct_private_ip;
        self.status_banner = crate::i18n::t("私有网段直连策略已更新").into();
        self.recompile();
    }

    pub fn toggle_tun_strict_route(&mut self) {
        self.config.tun.strict_route = !self.config.tun.strict_route;
        self.status_banner = crate::i18n::t1("TUN strict_route 已{0}", &(if self.config.tun.strict_route { crate::i18n::t("开启") } else { crate::i18n::t("关闭（推荐，防 VPN/Docker/沙盒冲突）") }));
        self.recompile();
    }

    pub fn set_tun_stack(&mut self, stack: &str) {
        self.config.tun.stack = stack.to_string();
        self.status_banner = crate::i18n::t1("TUN 协议栈已设为 {0}", &(stack));
        self.recompile();
    }

    pub fn set_tun_mtu(&mut self, mtu: u32) {
        self.config.tun.mtu = mtu;
        self.status_banner = crate::i18n::t1("TUN MTU 已设为 {0}", &(mtu));
        self.recompile();
    }

    pub fn save_tun_protection_lists(&mut self, cx: &Context<Self>) {
        let excludes: Vec<String> = self
            .tun_exclude_input
            .read(cx)
            .value()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let ports: Vec<u16> = self
            .tun_bypass_ports_input
            .read(cx)
            .value()
            .split(',')
            .filter_map(|s| s.trim().parse::<u16>().ok())
            .collect();
        self.config.tun.route_exclude_address = excludes;
        self.config.tun.bypass_sniff_ports = ports;
        self.status_banner = crate::i18n::t("已保存 TUN 路由排除网段与免 Sniff 端口").into();
        self.recompile();
    }

    pub fn copy_terminal_proxy_env(&mut self, cx: &mut Context<Self>) {
        let p = self.config.mixed_port;
        let cmd = format!(
            "export HTTP_PROXY=http://127.0.0.1:{p} HTTPS_PROXY=http://127.0.0.1:{p} ALL_PROXY=socks5h://127.0.0.1:{p} NO_PROXY=localhost,127.0.0.1,::1,.local,.lan,.internal,.orb.local,.ts.net,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
        );
        cx.write_to_clipboard(ClipboardItem::new_string(cmd));
        self.status_banner = crate::i18n::t("已复制终端代理环境变量（含完整内网 NO_PROXY 白名单）").into();
    }

    // ---- Network Conditioning / Chaos Engine ----

    pub fn toggle_chaos(&mut self) {
        self.config.chaos.enabled = !self.config.chaos.enabled;
        self.status_banner = if self.config.chaos.enabled {
            crate::i18n::t("弱网 / 混沌模拟已开启").into()
        } else {
            crate::i18n::t("弱网 / 混沌模拟已关闭（恢复正常网络）").into()
        };
        self.recompile();
    }

    pub fn apply_chaos_inputs(&mut self, cx: &Context<Self>) {
        self.config.chaos.host_contains = self.chaos_host_input.read(cx).value().trim().to_string();
        self.config.chaos.delay_ms = self
            .chaos_delay_input
            .read(cx)
            .value()
            .trim()
            .parse::<u64>()
            .unwrap_or(0)
            .min(10_000);
        self.config.chaos.bandwidth_kbps = self
            .chaos_bw_input
            .read(cx)
            .value()
            .trim()
            .parse::<u64>()
            .unwrap_or(0);
        self.config.chaos.drop_percent = self
            .chaos_drop_input
            .read(cx)
            .value()
            .trim()
            .parse::<u8>()
            .unwrap_or(0)
            .min(100);
        self.status_banner = crate::i18n::t3("已更新弱网参数: +{0}ms · {1}KB/s · 丢包 {2}%", &(self.config.chaos.delay_ms), &(self.config.chaos.bandwidth_kbps), &(self.config.chaos.drop_percent));
        self.recompile();
    }

    pub fn apply_chaos_preset(
        &mut self,
        enabled: bool,
        delay_ms: u64,
        bw_kbps: u64,
        drop_pct: u8,
        label: &str,
        cx: &mut Context<Self>,
    ) {
        self.config.chaos.enabled = enabled;
        self.config.chaos.delay_ms = delay_ms;
        self.config.chaos.bandwidth_kbps = bw_kbps;
        self.config.chaos.drop_percent = drop_pct;
        self.chaos_delay_input.update(cx, |tf, cx| tf.set_value(delay_ms.to_string(), cx));
        self.chaos_bw_input.update(cx, |tf, cx| tf.set_value(bw_kbps.to_string(), cx));
        self.chaos_drop_input.update(cx, |tf, cx| tf.set_value(drop_pct.to_string(), cx));
        self.status_banner = crate::i18n::t1("弱网预设已切换: {0}", &(label));
        self.recompile();
    }

    // ---- Swiss Army Knife Toolkit Actions ----

    pub fn refresh_network_radar(&mut self) {
        if self.radar_loading {
            return;
        }
        self.radar_loading = true;
        let mixed = self.config.mixed_port;
        let mitm = self.config.mitm.listen_port;
        let dns = self.config.mitm.dns_capture_port;
        let slot = Arc::clone(&self.radar_slot);
        self.tokio_rt.spawn_blocking(move || {
            let ports = list_listening_ports();
            let ifaces = list_network_interfaces();
            let rt = get_routing_table_summary();
            let checks = run_tun_conflict_audit(mixed, mitm, dns);
            if let Ok(mut g) = slot.write() {
                *g = Some((ports, ifaces, rt, checks));
            }
        });
    }

    pub fn kill_listening_pid(&mut self, pid: u32) {
        match kill_process_by_pid(pid) {
            Ok(msg) => {
                self.status_banner = msg;
                self.refresh_network_radar();
            }
            Err(e) => {
                self.status_banner = e;
            }
        }
    }

    pub fn run_dns_lab_now(&mut self, cx: &Context<Self>) {
        let domain = self.dns_lab_domain_input.read(cx).value().trim().to_string();
        if domain.is_empty() {
            self.status_banner = crate::i18n::t("请输入要查询的域名").into();
            return;
        }
        self.dns_lab_running = true;
        let rtype = self.dns_lab_type.clone();
        let local = self.config.dns.local_dns.clone();
        let slot = Arc::clone(&self.dns_lab_slot);
        self.status_banner = crate::i18n::t2("正在并行对比 {0} ({1}) 的多源 DNS 解析...", &(domain), &(self.dns_lab_type));
        self.tokio_rt.spawn(async move {
            let report = run_dns_lab(&domain, &rtype, &local).await;
            if let Ok(mut g) = slot.write() {
                *g = Some(report);
            }
        });
    }

    pub fn run_tls_inspect_now(&mut self, cx: &Context<Self>) {
        let raw = self.tls_host_input.read(cx).value().trim().to_string();
        if raw.is_empty() {
            self.status_banner = crate::i18n::t("请输入 TLS 目标域名").into();
            return;
        }
        let (host, port) = match raw.rsplit_once(':') {
            Some((h, p)) => (
                h.trim().to_string(),
                p.trim().parse::<u16>().unwrap_or(443),
            ),
            None => (raw, 443),
        };
        self.tls_running = true;
        let slot = Arc::clone(&self.tls_slot);
        self.tokio_rt.spawn(async move {
            let res = inspect_tls_endpoint(&host, port)
                .await
                .map_err(|e| e.to_string());
            if let Ok(mut g) = slot.write() {
                *g = Some(res);
            }
        });
        self.status_banner = crate::i18n::t1("正在检查 TLS 握手与证书链: {0}", &(self.tls_host_input.read(cx).value()));
    }

    pub fn run_port_scan_now(&mut self, cx: &Context<Self>) {
        let host = self.scan_host_input.read(cx).value().trim().to_string();
        let ports: Vec<u16> = self
            .scan_ports_input
            .read(cx)
            .value()
            .split([',', ' '])
            .filter_map(|s| s.trim().parse::<u16>().ok())
            .collect();
        if host.is_empty() || ports.is_empty() {
            self.status_banner = crate::i18n::t("请填写目标主机与端口列表").into();
            return;
        }
        self.scan_running = true;
        let slot = Arc::clone(&self.scan_slot);
        self.status_banner = crate::i18n::t2("正在并发探测 {0} 的 {1} 个端口...", &(host), &(ports.len()));
        self.tokio_rt.spawn(async move {
            let res = scan_tcp_ports(&host, &ports, 800).await;
            if let Ok(mut g) = slot.write() {
                *g = Some(res);
            }
        });
    }

    pub fn run_traceroute_now(&mut self, cx: &Context<Self>) {
        let host = self.trace_host_input.read(cx).value().trim().to_string();
        if host.is_empty() {
            self.status_banner = crate::i18n::t("请输入路由追踪目标").into();
            return;
        }
        self.trace_running = true;
        let slot = Arc::clone(&self.trace_slot);
        self.tokio_rt.spawn_blocking(move || {
            let out = run_traceroute(&host);
            if let Ok(mut g) = slot.write() {
                *g = Some(out);
            }
        });
        self.status_banner = crate::i18n::t1("正在追踪至 {0} 的网络路径...", &(self.trace_host_input.read(cx).value()));
    }

    pub fn run_raw_socket_now(&mut self, cx: &Context<Self>) {
        let host = self.sock_host_input.read(cx).value().trim().to_string();
        let port = self
            .sock_port_input
            .read(cx)
            .value()
            .trim()
            .parse::<u16>()
            .unwrap_or(0);
        if host.is_empty() || port == 0 {
            self.status_banner = crate::i18n::t("请填写正确的目标主机与端口").into();
            return;
        }
        let raw_payload = self.sock_payload_input.read(cx).value().to_string();
        let bytes = if self.sock_hex_mode {
            decode_hex(&raw_payload.replace(' ', ""))
        } else {
            raw_payload
                .replace("\\r\\n", "\r\n")
                .replace("\\n", "\n")
                .into_bytes()
        };
        let proto = self.sock_proto.clone();
        self.sock_running = true;
        let slot = Arc::clone(&self.sock_slot);
        self.tokio_rt.spawn(async move {
            let res = raw_socket_exchange(&proto, &host, port, &bytes, 2500)
                .await
                .map_err(|e| e.to_string());
            if let Ok(mut g) = slot.write() {
                *g = Some(res);
            }
        });
    }

    pub fn add_port_forward(&mut self, cx: &Context<Self>) {
        let local_port = self
            .fwd_local_input
            .read(cx)
            .value()
            .trim()
            .parse::<u16>()
            .unwrap_or(0);
        let remote = self.fwd_remote_input.read(cx).value().trim().to_string();
        let Some((rhost, rport_s)) = remote.rsplit_once(':') else {
            self.status_banner = crate::i18n::t("远端地址格式应为 host:port，例如 10.0.0.5:5432").into();
            return;
        };
        let rport = rport_s.trim().parse::<u16>().unwrap_or(0);
        if local_port == 0 || rport == 0 {
            self.status_banner = crate::i18n::t("请输入有效端口 (1-65535)").into();
            return;
        }
        let proxy_addr = if self.fwd_via_proxy {
            Some(SocketAddr::from(([127, 0, 0, 1], self.config.mixed_port)))
        } else {
            None
        };
        let mgr = Arc::clone(&self.port_forward_mgr);
        let res = self.tokio_rt.block_on(mgr.start_forward(
            local_port,
            rhost.trim().to_string(),
            rport,
            proxy_addr,
        ));
        match res {
            Ok(_) => {
                self.active_forwards = self.port_forward_mgr.list();
                self.status_banner = crate::i18n::t3("已建立端口转发: 127.0.0.1:{0} → {1}{2}", &(local_port), &(remote), &(if self.fwd_via_proxy { crate::i18n::t(" (经代理)") } else { "" }));
            }
            Err(e) => self.status_banner = crate::i18n::t1("端口转发失败: {0}", &(e)),
        }
    }

    pub fn stop_port_forward(&mut self, id: &str) {
        self.port_forward_mgr.stop_forward(id);
        self.active_forwards = self.port_forward_mgr.list();
        self.status_banner = crate::i18n::t("已停止端口转发").into();
    }

    pub fn run_decoder(&mut self, mode: &str, cx: &Context<Self>) {
        self.decoder_mode = mode.to_string();
        let input = self.decoder_input.read(cx).value().to_string();
        self.decoder_output = match decode_transform(mode, &input) {
            Ok(out) => out,
            Err(e) => crate::i18n::t1("错误: {0}", &(e)),
        };
    }

    pub fn run_line_diff(&mut self, cx: &Context<Self>) {
        let left = self.diff_left_input.read(cx).value().replace("\\n", "\n");
        let right = self.diff_right_input.read(cx).value().replace("\\n", "\n");
        self.diff_lines = compute_line_diff(&left, &right);
    }

    pub fn send_capture_to_repeater(&mut self, ex: &CapturedExchange, cx: &mut Context<Self>) {
        self.rep_method = ex.method.clone();
        let url = format!("{}://{}{}", ex.scheme, ex.host, ex.path);
        self.rep_url_input.update(cx, |tf, cx| tf.set_value(url, cx));
        let hdrs = ex
            .req_headers
            .iter()
            .filter(|(k, _)| !k.starts_with(':') && !k.eq_ignore_ascii_case("content-length"))
            .map(|(k, v)| format!("{}: {}", k, v))
            .collect::<Vec<_>>()
            .join("; ");
        self.rep_headers_input.update(cx, |tf, cx| tf.set_value(hdrs, cx));
        self.rep_body_input
            .update(cx, |tf, cx| tf.set_value(ex.req_body_preview.clone(), cx));
        self.rep_prev_body = Some(ex.resp_body_preview.clone());
        self.active_tab = ActiveTab::Capture;
        self.capture_sub_tab = CaptureSubTab::Repeater;
        self.status_banner = crate::i18n::t2("已送入 Repeater: {0} {1}", &(ex.method), &(ex.path));
    }

    pub fn send_repeater_now(&mut self, cx: &Context<Self>) {
        let url = self.rep_url_input.read(cx).value().trim().to_string();
        if url.is_empty() {
            self.status_banner = crate::i18n::t("请输入完整请求 URL").into();
            return;
        }
        let hdrs: Vec<(String, String)> = self
            .rep_headers_input
            .read(cx)
            .value()
            .split(';')
            .filter_map(|seg| {
                let (k, v) = seg.split_once(':')?;
                let kt = k.trim();
                if kt.is_empty() {
                    None
                } else {
                    Some((kt.to_string(), v.trim().to_string()))
                }
            })
            .collect();
        let req = RepeaterRequest {
            method: self.rep_method.clone(),
            url,
            headers: hdrs,
            body: self.rep_body_input.read(cx).value().to_string(),
        };
        let proxy_addr = if self.rep_via_proxy {
            let p = if self.mitm_handle.is_some() {
                self.config.mitm.listen_port
            } else {
                self.config.mixed_port
            };
            Some(SocketAddr::from(([127, 0, 0, 1], p)))
        } else {
            None
        };
        self.rep_running = true;
        let slot = Arc::clone(&self.rep_slot);
        self.tokio_rt.spawn(async move {
            let res = send_repeater_request(&req, proxy_addr)
                .await
                .map_err(|e| e.to_string());
            if let Ok(mut g) = slot.write() {
                *g = Some(res);
            }
        });
    }

    pub fn clash_controller_addr(&self) -> String {
        format!("127.0.0.1:{}", self.config.clash_api_port)
    }

    pub fn open_modal(
        &mut self,
        modal: ActiveModal,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.show_profile_menu = false;
        self.context_menu = None;
        self.active_picker = None;
        let focus_target = match &modal {
            ActiveModal::EditRouteRule(None) => {
                self.new_rule_kind = RuleKind::DomainSuffix;
                self.new_rule_target = if self.config.policy_groups.iter().any(|g| g.tag == "Proxy") {
                    "Proxy".into()
                } else {
                    "DIRECT".into()
                };
                self.rule_pattern_input.update(cx, |tf, cx| tf.clear(cx));
                self.rule_note_input.update(cx, |tf, cx| tf.clear(cx));
                Some(self.rule_pattern_input.read(cx).focus_handle(cx))
            }
            ActiveModal::EditRouteRule(Some(rid)) => {
                if let Some(rr) = self.config.route_rules.iter().find(|r| r.id == *rid).cloned() {
                    self.new_rule_kind = rr.kind;
                    self.new_rule_target = rr.target_outbound;
                    self.rule_pattern_input.update(cx, |tf, cx| tf.set_value(rr.pattern, cx));
                    self.rule_note_input.update(cx, |tf, cx| tf.set_value(rr.note, cx));
                }
                Some(self.rule_pattern_input.read(cx).focus_handle(cx))
            }
            ActiveModal::EditRewriteRule(None) => {
                self.rw_name_input.update(cx, |tf, cx| tf.clear(cx));
                self.rw_host_input.update(cx, |tf, cx| tf.clear(cx));
                self.rw_path_input.update(cx, |tf, cx| tf.clear(cx));
                self.rw_body_input.update(cx, |tf, cx| tf.clear(cx));
                self.rw_map_remote_input.update(cx, |tf, cx| tf.clear(cx));
                self.rw_replace_from_input.update(cx, |tf, cx| tf.clear(cx));
                self.rw_replace_to_input.update(cx, |tf, cx| tf.clear(cx));
                self.rw_del_hdr_input.update(cx, |tf, cx| tf.clear(cx));
                self.rw_script_input.update(cx, |tf, cx| tf.clear(cx));
                self.rw_req_hdr_input.update(cx, |tf, cx| tf.clear(cx));
                self.rw_resp_hdr_input.update(cx, |tf, cx| tf.clear(cx));
                self.rw_url_regex_input.update(cx, |tf, cx| tf.clear(cx));
                self.rw_url_redirect_input.update(cx, |tf, cx| tf.clear(cx));
                self.rw_map_local_file_input.update(cx, |tf, cx| tf.clear(cx));
                Some(self.rw_name_input.read(cx).focus_handle(cx))
            }
            ActiveModal::EditRewriteRule(Some(_)) => {
                Some(self.rw_name_input.read(cx).focus_handle(cx))
            }
            ActiveModal::EditProxyNode(None) => {
                self.node_edit_proto = ProxyProtocol::Shadowsocks;
                self.node_edit_tls = false;
                self.node_edit_skip_cert = false;
                self.node_tag_input.update(cx, |tf, cx| tf.clear(cx));
                self.node_server_input.update(cx, |tf, cx| tf.clear(cx));
                self.node_port_input.update(cx, |tf, cx| tf.set_value("443", cx));
                self.node_secret_input.update(cx, |tf, cx| tf.clear(cx));
                self.node_method_input.update(cx, |tf, cx| tf.set_value("aes-256-gcm", cx));
                self.node_sni_input.update(cx, |tf, cx| tf.clear(cx));
                self.node_ws_path_input.update(cx, |tf, cx| tf.clear(cx));
                self.node_detour_input.update(cx, |tf, cx| tf.clear(cx));
                self.node_reality_pk_input.update(cx, |tf, cx| tf.clear(cx));
                self.node_reality_sid_input.update(cx, |tf, cx| tf.clear(cx));
                self.node_ws_host_input.update(cx, |tf, cx| tf.clear(cx));
                self.node_grpc_svc_input.update(cx, |tf, cx| tf.clear(cx));
                self.node_alpn_input.update(cx, |tf, cx| tf.clear(cx));
                self.node_obfs_input.update(cx, |tf, cx| tf.clear(cx));
                self.node_obfs_pw_input.update(cx, |tf, cx| tf.clear(cx));
                self.node_wg_addr_input.update(cx, |tf, cx| tf.clear(cx));
                self.node_wg_peer_pk_input.update(cx, |tf, cx| tf.clear(cx));
                self.node_ssh_key_input.update(cx, |tf, cx| tf.clear(cx));
                Some(self.node_tag_input.read(cx).focus_handle(cx))
            }
            ActiveModal::EditProxyNode(Some(nid)) => {
                if let Some(n) = self.config.nodes.iter().find(|n| n.id == *nid).cloned() {
                    self.node_edit_proto = n.protocol;
                    self.node_edit_tls = n.tls;
                    self.node_edit_skip_cert = n.skip_cert_verify;
                    self.node_tag_input.update(cx, |tf, cx| tf.set_value(n.tag, cx));
                    self.node_server_input.update(cx, |tf, cx| tf.set_value(n.server, cx));
                    self.node_port_input.update(cx, |tf, cx| tf.set_value(n.port.to_string(), cx));
                    self.node_secret_input.update(cx, |tf, cx| tf.set_value(n.password_or_uuid, cx));
                    self.node_method_input.update(cx, |tf, cx| tf.set_value(n.method_or_flow, cx));
                    self.node_sni_input.update(cx, |tf, cx| tf.set_value(n.sni.unwrap_or_default(), cx));
                    self.node_ws_path_input.update(cx, |tf, cx| tf.set_value(n.ws_path.unwrap_or_default(), cx));
                    self.node_detour_input.update(cx, |tf, cx| tf.set_value(n.detour.unwrap_or_default(), cx));
                    self.node_reality_pk_input.update(cx, |tf, cx| tf.set_value(n.reality_public_key.unwrap_or_default(), cx));
                    self.node_reality_sid_input.update(cx, |tf, cx| tf.set_value(n.reality_short_id.unwrap_or_default(), cx));
                    self.node_ws_host_input.update(cx, |tf, cx| tf.set_value(n.ws_host.unwrap_or_default(), cx));
                    self.node_grpc_svc_input.update(cx, |tf, cx| tf.set_value(n.grpc_service_name.unwrap_or_default(), cx));
                    self.node_alpn_input.update(cx, |tf, cx| tf.set_value(n.alpn.join(", "), cx));
                    self.node_obfs_input.update(cx, |tf, cx| tf.set_value(n.obfs.unwrap_or_default(), cx));
                    self.node_obfs_pw_input.update(cx, |tf, cx| tf.set_value(n.obfs_password.unwrap_or_default(), cx));
                    self.node_wg_addr_input.update(cx, |tf, cx| tf.set_value(n.wg_local_address.unwrap_or_default(), cx));
                    self.node_wg_peer_pk_input.update(cx, |tf, cx| tf.set_value(n.wg_peer_public_key.unwrap_or_default(), cx));
                    self.node_ssh_key_input.update(cx, |tf, cx| tf.set_value(n.ssh_private_key.unwrap_or_default(), cx));
                }
                Some(self.node_tag_input.read(cx).focus_handle(cx))
            }
            ActiveModal::EditPolicyGroup(None) => {
                self.grp_new_kind = PolicyGroupKind::Select;
                self.grp_name_input.update(cx, |tf, cx| tf.clear(cx));
                self.grp_members_input.update(cx, |tf, cx| tf.clear(cx));
                self.grp_include_input.update(cx, |tf, cx| tf.clear(cx));
                self.grp_exclude_input.update(cx, |tf, cx| tf.clear(cx));
                self.grp_interval_input.update(cx, |tf, cx| tf.set_value("180", cx));
                self.grp_tolerance_input.update(cx, |tf, cx| tf.set_value("50", cx));
                Some(self.grp_name_input.read(cx).focus_handle(cx))
            }
            ActiveModal::EditPolicyGroup(Some(gid)) => {
                if let Some(g) = self.config.policy_groups.iter().find(|g| g.id == *gid).cloned() {
                    self.grp_new_kind = g.kind;
                    self.grp_name_input.update(cx, |tf, cx| tf.set_value(g.tag, cx));
                    self.grp_members_input.update(cx, |tf, cx| tf.set_value(g.members.join(", "), cx));
                    self.grp_include_input.update(cx, |tf, cx| tf.set_value(g.include_filter.unwrap_or_default(), cx));
                    self.grp_exclude_input.update(cx, |tf, cx| tf.set_value(g.exclude_filter.unwrap_or_default(), cx));
                    self.grp_interval_input.update(cx, |tf, cx| tf.set_value(g.interval_secs.to_string(), cx));
                    self.grp_tolerance_input.update(cx, |tf, cx| tf.set_value(g.tolerance_ms.to_string(), cx));
                }
                Some(self.grp_name_input.read(cx).focus_handle(cx))
            }
            ActiveModal::AddBreakpointRule => {
                self.bp_host_input.update(cx, |tf, cx| tf.clear(cx));
                self.bp_path_input.update(cx, |tf, cx| tf.clear(cx));
                Some(self.bp_host_input.read(cx).focus_handle(cx))
            }
            ActiveModal::AddModule => {
                self.mod_name_input.update(cx, |tf, cx| tf.clear(cx));
                self.mod_domain_input.update(cx, |tf, cx| tf.clear(cx));
                Some(self.mod_name_input.read(cx).focus_handle(cx))
            }
            ActiveModal::ImportSgModule => {
                self.sgmodule_input.update(cx, |tf, cx| tf.clear(cx));
                Some(self.sgmodule_input.read(cx).focus_handle(cx))
            }
            ActiveModal::AddCronScript => {
                self.cron_name_input.update(cx, |tf, cx| tf.clear(cx));
                Some(self.cron_name_input.read(cx).focus_handle(cx))
            }
            ActiveModal::AttachExtraMatcher(id) => {
                self.selected_app_rule_id = Some(id.clone());
                self.app_extra_matcher_input.update(cx, |tf, cx| tf.clear(cx));
                Some(self.app_extra_matcher_input.read(cx).focus_handle(cx))
            }
            ActiveModal::EditSubscription(sid) => {
                if let Some(sub) = self.config.subscriptions.iter().find(|s| s.id == *sid).cloned() {
                    self.sub_edit_name_input.update(cx, |tf, cx| tf.set_value(sub.name, cx));
                    self.sub_edit_url_input.update(cx, |tf, cx| tf.set_value(sub.url, cx));
                    self.sub_edit_interval_input
                        .update(cx, |tf, cx| tf.set_value(sub.update_interval_hours.to_string(), cx));
                }
                Some(self.sub_edit_name_input.read(cx).focus_handle(cx))
            }
            ActiveModal::ViewEditSubscriptionFile(sid) => {
                self.load_subscription_raw_preview(sid, cx);
                Some(self.sub_raw_editor_input.read(cx).focus_handle(cx))
            }
        };
        if let Some(fh) = focus_target {
            window.focus(&fh, cx);
        }
        self.active_modal = Some(modal);
    }

    pub fn toggle_theme(&mut self) {
        let next = match self.config.ui.theme_preset {
            ThemePreset::SurgeCarbon => ThemePreset::SurgeLight,
            ThemePreset::SurgeLight => ThemePreset::ComicPop,
            ThemePreset::ComicPop => ThemePreset::SakuraAnime,
            ThemePreset::SakuraAnime => ThemePreset::CyberMatrix,
            ThemePreset::CyberMatrix => ThemePreset::SurgeCarbon,
        };
        self.set_theme_preset(next);
    }

    pub fn resolve_wallpaper_file(&self, preset: &str) -> Option<PathBuf> {
        let dir = self.wallpapers_dir.as_ref()?;
        let name = match preset {
            "comic-pop" => "comic-pop.png",
            "sakura-anime" => "sakura-anime.png",
            "cyber-neon" => "cyber-neon.png",
            _ => return None,
        };
        let p = dir.join(name);
        p.exists().then_some(p)
    }

    pub fn active_wallpaper_path(&self) -> Option<PathBuf> {
        resolve_wp_path(&self.wallpapers_dir, &self.config)
    }

    pub fn sync_ui_theme(&self) {
        let has_wp = self.active_wallpaper_path().is_some();
        theme::apply_ui_config(&self.config.ui, has_wp);
    }

    pub fn set_theme_preset(&mut self, preset: ThemePreset) {
        self.config.ui.theme_preset = preset;
        self.config.theme_light = preset.is_light();
        if self.config.ui.wallpaper_preset != "custom" {
            self.config.ui.wallpaper_preset = preset.default_wallpaper().to_string();
        }
        self.sync_ui_theme();
        self.push_toast(ToastLevel::Info, crate::i18n::t1("已切换主题: {0}", &(preset.label())));
        self.recompile();
    }

    pub fn set_accent_color(&mut self, accent: AccentColor) {
        self.config.ui.accent_color = accent;
        self.sync_ui_theme();
        self.push_toast(
            ToastLevel::Info,
            crate::i18n::t1("已切换强调色: {0}", &(crate::i18n::accent_color_label(accent))),
        );
        self.recompile();
    }

    pub fn set_locale(&mut self, locale: AppLocale, cx: &mut Context<Self>) {
        self.config.ui.locale = locale;
        crate::i18n::set_locale(locale);
        cx.set_menus(crate::build_app_menus());
        let label = crate::i18n::locale_display_label(locale);
        self.push_toast(ToastLevel::Info, format!("{} · {}", crate::i18n::t("界面语言"), label));
        self.recompile();
        cx.notify();
    }

    pub fn cycle_locale(&mut self, cx: &mut Context<Self>) {
        let next = self.config.ui.locale.next();
        self.set_locale(next, cx);
    }

    pub fn push_toast(&mut self, level: ToastLevel, msg: impl Into<String>) {
        let text = strip_ansi_codes(&crate::i18n::tr(&msg.into()));
        self.status_banner = text.clone();
        if let Some(last) = self.toasts.last_mut() {
            if last.text == text && last.level == level {
                last.created_at = Instant::now();
                return;
            }
        }
        let id = self.next_toast_id;
        self.next_toast_id = self.next_toast_id.wrapping_add(1);
        self.toasts.push(ToastMessage {
            id,
            level,
            text,
            created_at: Instant::now(),
        });
        while self.toasts.len() > 3 {
            self.toasts.remove(0);
        }
    }

    /// Rebuilds the 2 clean core policy groups (`Proxy` and `Auto`) from enabled subscriptions & manual nodes.
    pub fn rebuild_core_policy_groups(&mut self) {
        let enabled_user_nodes: Vec<String> = self
            .config
            .nodes
            .iter()
            .filter(|n| {
                !matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block)
                    && self.config.is_node_source_enabled(n)
                    && !is_info_dummy_node(&n.tag)
            })
            .map(|n| n.tag.clone())
            .collect();

        let auto_members = if enabled_user_nodes.is_empty() {
            vec!["DIRECT".to_string()]
        } else {
            enabled_user_nodes.clone()
        };
        if let Some(auto_g) = self.config.policy_groups.iter_mut().find(|g| g.tag == "Auto") {
            auto_g.kind = PolicyGroupKind::UrlTest;
            auto_g.members = auto_members.clone();
            if !auto_g.members.contains(&auto_g.selected) {
                auto_g.selected = auto_members[0].clone();
            }
        } else {
            self.config.policy_groups.push(PolicyGroup {
                id: "grp-auto".into(),
                tag: "Auto".into(),
                kind: PolicyGroupKind::UrlTest,
                members: auto_members.clone(),
                selected: auto_members[0].clone(),
                test_url: self.config.url_test_url.clone(),
                include_filter: None,
                exclude_filter: None,
                interval_secs: 180,
                tolerance_ms: 50,
            });
        }

        let mut proxy_members = vec!["Auto".to_string()];
        for (region, _) in self.config.dynamic_region_groups() {
            let t = region.auto_tag.to_string();
            if !proxy_members.contains(&t) {
                proxy_members.push(t);
            }
        }
        for tag in &enabled_user_nodes {
            if !proxy_members.contains(tag) {
                proxy_members.push(tag.clone());
            }
        }
        proxy_members.push("DIRECT".into());

        if let Some(proxy_g) = self.config.policy_groups.iter_mut().find(|g| g.tag == "Proxy") {
            proxy_g.kind = PolicyGroupKind::Select;
            proxy_g.members = proxy_members.clone();
            if !proxy_g.members.contains(&proxy_g.selected) {
                proxy_g.selected = if !enabled_user_nodes.is_empty() {
                    "Auto".into()
                } else {
                    "DIRECT".into()
                };
            }
        } else {
            self.config.policy_groups.insert(
                0,
                PolicyGroup {
                    id: "grp-proxy".into(),
                    tag: "Proxy".into(),
                    kind: PolicyGroupKind::Select,
                    members: proxy_members,
                    selected: if !enabled_user_nodes.is_empty() {
                        "Auto".into()
                    } else {
                        "DIRECT".into()
                    },
                    test_url: self.config.url_test_url.clone(),
                    include_filter: None,
                    exclude_filter: None,
                    interval_secs: 180,
                    tolerance_ms: 50,
                },
            );
        }
    }

    pub fn toggle_subscription_enabled(&mut self, sub_id: &str) {
        if let Some(sub) = self.config.subscriptions.iter_mut().find(|s| s.id == sub_id) {
            sub.enabled = !sub.enabled;
            let state_lbl = if sub.enabled {
                crate::i18n::t("已启用")
            } else {
                crate::i18n::t("已停用")
            };
            let name = sub.name.clone();
            self.rebuild_core_policy_groups();
            self.push_toast(ToastLevel::Info, crate::i18n::t2("订阅 [{0}] {1}", &(name), &(state_lbl)));
            self.recompile();
        }
    }

    pub fn apply_rule_preset(&mut self, preset: RulePresetProfile) {
        self.config.rule_preset = preset;
        let user_custom: Vec<RouteRule> = self
            .config
            .route_rules
            .iter()
            .filter(|r| !r.id.starts_with("rr-pre-") && r.source_id.is_none() && !r.id.starts_with("rr-bl-"))
            .cloned()
            .collect();
        let mut next_rules = AppConfig::rules_for_preset(preset);
        for cr in user_custom {
            if !next_rules.iter().any(|r| r.kind == cr.kind && r.pattern.eq_ignore_ascii_case(&cr.pattern)) {
                next_rules.insert(0, cr);
            }
        }
        self.config.route_rules = next_rules;
        self.push_toast(ToastLevel::Success, crate::i18n::t1("已切换分流方案: {0}", &(preset.label())));
        self.recompile();
    }

    pub fn sync_github_rulesets_now(&mut self) {
        if self.ruleset_syncing {
            return;
        }
        let mut items: Vec<(String, bool)> = Vec::new();
        for rr in &self.config.route_rules {
            match rr.kind {
                RuleKind::GeoSite => {
                    let p = rr.pattern.trim().to_ascii_lowercase();
                    if !p.is_empty() && !items.iter().any(|(x, g)| !*g && x == &p) {
                        items.push((p, false));
                    }
                }
                RuleKind::GeoIp => {
                    let p = rr.pattern.trim().to_ascii_lowercase();
                    if !p.is_empty() && p != "private" && p != "lan" && !items.iter().any(|(x, g)| *g && x == &p) {
                        items.push((p, true));
                    }
                }
                _ => {}
            }
        }
        if items.is_empty() {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("当前规则中没有 GeoSite / GeoIP 规则集"));
            return;
        }
        self.ruleset_syncing = true;
        self.status_banner = crate::i18n::t1("正在从 GitHub 同步 {0} 个开源 .srs 规则集...", &(items.len()));
        let dest = self.data_dir.join("rule-sets");
        let mut proxies = Vec::new();
        if self.config.proxy_enabled {
            proxies.push(format!("http://127.0.0.1:{}", self.config.mixed_port));
        }
        let slot = Arc::clone(&self.ruleset_sync_slot);
        self.tokio_rt.spawn(async move {
            let res = sync_github_rulesets(&items, &dest, &proxies).await;
            if let Ok(mut g) = slot.write() {
                *g = Some(res);
            }
        });
    }

    pub fn probe_active_exit_node_intel(&mut self) {
        if !self.config.proxy_enabled {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("请先启动代理核心，再检测当前出口节点的家宽/IDC 类型"));
            return;
        }
        let tag = self
            .config
            .policy_groups
            .iter()
            .find(|g| g.tag == "Proxy")
            .map(|g| g.selected.clone())
            .unwrap_or_else(|| self.config.default_outbound.clone());
        self.probe_node_ip_intel(tag);
    }

    pub fn probe_node_ip_intel(&mut self, node_tag: String) {
        if self.ip_intel_running {
            return;
        }
        if !self.config.proxy_enabled {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("请先开启代理后再检测节点真实 IP 类型"));
            return;
        }
        if self.config.mode == ProxyMode::Direct {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("当前为直连模式，请切换为规则或全局模式后再检测出口 IP"));
            return;
        }
        self.ip_intel_running = true;
        self.status_banner = crate::i18n::t1("正在检测节点 [{0}] 的出口 IP 类型 (家宽/IDC)...", &(node_tag));
        let api_port = self.config.clash_api_port;
        let proxy_addr = if self.config.inbound_mode == InboundMode::Tun {
            None
        } else {
            Some(SocketAddr::from(([127, 0, 0, 1], self.config.mixed_port)))
        };
        let prev_selected = self
            .live_group_now
            .get("Proxy")
            .cloned()
            .or_else(|| {
                self.config
                    .policy_groups
                    .iter()
                    .find(|g| g.tag == "Proxy")
                    .map(|g| g.selected.clone())
            });
        let slot = Arc::clone(&self.ip_intel_slot);
        let is_concrete_node = self.config.nodes.iter().any(|n| n.tag == node_tag);
        self.tokio_rt.spawn(async move {
            let api_addr = format!("127.0.0.1:{}", api_port);
            let switched = if is_concrete_node && prev_selected.as_deref() != Some(node_tag.as_str()) {
                let ok = select_proxy_group_member(&api_addr, "Proxy", &node_tag).await.is_ok();
                if ok {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
                ok
            } else {
                false
            };
            let res = probe_exit_ip_intel(proxy_addr)
                .await
                .map_err(|e| e.to_string());
            if switched {
                if let Some(prev) = prev_selected {
                    let _ = select_proxy_group_member(&api_addr, "Proxy", &prev).await;
                }
            }
            if let Ok(mut g) = slot.write() {
                *g = Some((node_tag, res));
            }
        });
    }

    pub fn run_region_latency_test(&mut self, region_code: &'static str) {
        let region_tags: Vec<String> = self
            .config
            .nodes
            .iter()
            .filter(|n| {
                !matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block)
                    && self.config.is_node_source_enabled(n)
                    && !is_info_dummy_node(&n.tag)
                    && infer_node_region(&n.tag).code == region_code
            })
            .map(|n| n.tag.clone())
            .collect();
        if !region_tags.is_empty() {
            self.run_latency_test_for_tags(Some(region_tags));
        }
    }

    pub fn dismiss_toast(&mut self, id: u64) {
        self.toasts.retain(|t| t.id != id);
    }

    pub fn reset_traffic_analytics(&mut self) {
        self.traffic_by_process.clear();
        self.traffic_by_host.clear();
        self.traffic_by_outbound.clear();
        self.rule_hit_counts.clear();
        self.closed_connections.clear();
        self.analytics_conn_bytes.clear();
        self.push_toast(ToastLevel::Info, crate::i18n::t("已重置会话流量统计与历史连接"));
    }

    pub fn set_wallpaper_preset(&mut self, preset: &str) {
        self.config.ui.wallpaper_preset = preset.to_string();
        self.sync_ui_theme();
        self.status_banner = if preset == "none" {
            crate::i18n::t("已切换为纯净纯色背景").into()
        } else {
            crate::i18n::t1("已应用背景壁纸: {0}", &(preset))
        };
        self.recompile();
    }

    pub fn pick_custom_wallpaper(&mut self) {
        if let Some(path) = pick_image_file_native(crate::i18n::t("选择背景壁纸图片 (PNG / JPG / WebP)")) {
            self.config.ui.custom_wallpaper_path = Some(path);
            self.config.ui.wallpaper_preset = "custom".into();
            self.sync_ui_theme();
            self.status_banner = crate::i18n::t("已应用自定义本地背景壁纸").into();
            self.recompile();
        }
    }

    pub fn set_wallpaper_opacity(&mut self, opacity: f32) {
        self.config.ui.wallpaper_opacity = opacity.clamp(0.1, 0.92);
        self.sync_ui_theme();
        self.recompile();
    }

    pub fn set_card_glass_opacity(&mut self, opacity: f32) {
        self.config.ui.card_glass_opacity = opacity.clamp(0.55, 1.0);
        self.sync_ui_theme();
        self.recompile();
    }

    pub fn set_font_style(&mut self, style: UiFontStyle) {
        self.config.ui.font_style = style;
        self.sync_ui_theme();
        self.status_banner = crate::i18n::t1("已切换界面字体: {0}", &(style.label()));
        self.recompile();
    }

    pub fn toggle_sidebar_collapsed(&mut self) {
        self.config.ui.sidebar_collapsed = !self.config.ui.sidebar_collapsed;
        self.recompile();
    }

    pub fn toggle_sidebar_item(&mut self, key: &str) {
        if key == "overview" || key == "appearance" {
            self.status_banner = crate::i18n::t("「概览」与「个性外观」固定保留，防止误藏").into();
            return;
        }
        if let Some(it) = self.config.ui.sidebar_items.iter_mut().find(|i| i.key == key) {
            it.visible = !it.visible;
        }
        self.recompile();
    }

    pub fn move_sidebar_item(&mut self, key: &str, delta: isize) {
        let len = self.config.ui.sidebar_items.len();
        if let Some(pos) = self.config.ui.sidebar_items.iter().position(|i| i.key == key) {
            let new_pos = (pos as isize + delta).clamp(0, len.saturating_sub(1) as isize) as usize;
            if new_pos != pos {
                self.config.ui.sidebar_items.swap(pos, new_pos);
                self.recompile();
            }
        }
    }

    pub fn reset_sidebar_menu(&mut self) {
        self.config.ui.sidebar_items = default_sidebar_items();
        self.status_banner = crate::i18n::t("已恢复默认侧边栏菜单顺序").into();
        self.recompile();
    }

    pub fn toggle_tray_tile(&mut self, tile_key: &str) {
        if let Some(pos) = self.config.ui.tray_tiles.iter().position(|k| k == tile_key) {
            if self.config.ui.tray_tiles.len() > 1 {
                self.config.ui.tray_tiles.remove(pos);
            } else {
                self.status_banner = crate::i18n::t("托盘控制中心至少保留 1 个磁贴").into();
                return;
            }
        } else {
            if self.config.ui.tray_tiles.len() >= 4 {
                self.config.ui.tray_tiles.remove(0);
            }
            self.config.ui.tray_tiles.push(tile_key.to_string());
        }
        self.recompile();
    }

    pub fn toggle_tray_show_chart(&mut self) {
        self.config.ui.tray_show_chart = !self.config.ui.tray_show_chart;
        self.recompile();
    }

    pub fn toggle_tray_show_policy(&mut self) {
        self.config.ui.tray_show_policy = !self.config.ui.tray_show_policy;
        self.recompile();
    }

    pub fn toggle_capture_sort(&mut self, col: CaptureSortColumn) {
        if self.capture_sort_col == col {
            self.capture_sort_asc = !self.capture_sort_asc;
        } else {
            self.capture_sort_col = col;
            self.capture_sort_asc = col != CaptureSortColumn::Id;
        }
    }

    pub fn resolve_breakpoint_modify_request(&mut self, id: u64, cx: &mut Context<Self>) {
        let path = self.bp_req_path_input.read(cx).value().trim().to_string();
        let hdr_raw = self.bp_req_header_input.read(cx).value().trim().to_string();
        let body_raw = self.bp_req_body_input.read(cx).value().to_string();
        let mut extra_headers = Vec::new();
        if let Some((k, v)) = hdr_raw.split_once(':') {
            let kt = k.trim();
            if !kt.is_empty() {
                extra_headers.push((kt.to_string(), v.trim().to_string()));
            }
        }
        let body = if body_raw.is_empty() {
            None
        } else {
            Some(body_raw)
        };
        self.resolve_breakpoint(
            id,
            BreakpointAction::ModifyRequest {
                path,
                extra_headers,
                body,
            },
        );
        self.bp_req_path_input.update(cx, |tf, cx| tf.clear(cx));
        self.bp_req_header_input.update(cx, |tf, cx| tf.clear(cx));
        self.bp_req_body_input.update(cx, |tf, cx| tf.clear(cx));
    }

    pub fn add_app_rule_from_directory_picker(&mut self) {
        if let Some(dir) = pick_directory_native(crate::i18n::t("选择需要独立分流的应用或游戏目录")) {
            let display = std::path::Path::new(&dir)
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| dir.clone());
            let matcher = AppMatcher::DirectoryPrefix(dir.clone());
            if self.config.app_rules.iter().any(|r| r.matcher == matcher) {
                self.status_banner = crate::i18n::t1("目录 [{0}] 已存在规则", &(display));
                return;
            }
            if let Some(png) = extract_app_icon_png(&dir, &self.data_dir.join("icon-cache")) {
                self.app_icon_cache.insert(dir.clone(), png);
            }
            let target = self
                .config
                .outbound_tags()
                .into_iter()
                .next()
                .unwrap_or_else(|| "Proxy".into());
            let id = Uuid::new_v4().to_string();
            self.config.app_rules.push(AppRule {
                id: id.clone(),
                display_name: display.clone(),
                matcher,
                extra_matchers: Vec::new(),
                target_outbound: target,
                mitm_enabled: false,
                enabled: true,
            });
            self.selected_app_rule_id = Some(id);
            self.log_hub.push("System", LogLevel::Info, crate::i18n::t1("添加游戏/应用目录规则: {0}", &(dir)));
            self.status_banner = crate::i18n::t1("已添加目录分流: {0}", &(display));
            self.recompile();
        }
    }

    pub fn quick_add_domain_rule(&mut self, host: &str, outbound: &str) {
        let clean = host.split(':').next().unwrap_or(host).trim().to_string();
        if clean.is_empty() {
            return;
        }
        self.config.route_rules.insert(
            0,
            RouteRule {
                id: Uuid::new_v4().to_string(),
                kind: RuleKind::DomainSuffix,
                pattern: clean.clone(),
                target_outbound: outbound.to_string(),
                note: crate::i18n::t("右键快捷添加").into(),
                enabled: true,
                source_id: None,
            },
        );
        self.context_menu = None;
        self.status_banner = crate::i18n::t2("已快捷添加规则: {0} → {1}", &(clean), &(outbound));
        self.recompile();
    }

    pub fn quick_add_breakpoint(&mut self, host: &str, path: &str) {
        self.config.breakpoint_rules.insert(
            0,
            BreakpointRule {
                id: Uuid::new_v4().to_string(),
                name: crate::i18n::t2("快捷断点 {0}{1}", &(host), &(path)),
                enabled: true,
                host_contains: host.to_string(),
                path_contains: path.to_string(),
                break_request: true,
                break_response: false,
            },
        );
        self.context_menu = None;
        self.active_tab = ActiveTab::Capture;
        self.capture_sub_tab = CaptureSubTab::Breakpoints;
        self.status_banner = crate::i18n::t2("已添加断点: {0}{1}", &(host), &(path));
        self.recompile();
    }

    pub fn copy_text(&mut self, text: String, label: &str, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.context_menu = None;
        self.push_toast(ToastLevel::Success, crate::i18n::t1("已复制{0}到剪贴板", &(label)));
    }

    // ---- Multi-Profile ----

    pub fn sync_config_inputs(&mut self, cx: &mut Context<Self>) {
        let cfg = &self.config;
        let local_dns = cfg.dns.local_dns.clone();
        let remote_dns = cfg.dns.remote_dns.clone();
        let fallback_dns = cfg.dns.fallback_dns.clone();
        let fakeip_range = cfg.dns.fake_ip_inet4_range.clone();
        let mitm_hosts = cfg.mitm.hostnames.join(", ");
        let ponte_tok = cfg.ponte_token.clone();
        let tun_exc = cfg.tun.route_exclude_address.join(", ");
        let tun_ports = cfg
            .tun
            .bypass_sniff_ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let chaos_host = cfg.chaos.host_contains.clone();
        let chaos_delay = cfg.chaos.delay_ms.to_string();
        let chaos_bw = cfg.chaos.bandwidth_kbps.to_string();
        let chaos_drop = cfg.chaos.drop_percent.to_string();
        let p_mixed = cfg.mixed_port.to_string();
        let p_mitm = cfg.mitm.listen_port.to_string();
        let p_egress = cfg.mitm.egress_socks_port.to_string();
        let p_clash = cfg.clash_api_port.to_string();
        let bypass_str = cfg.system_proxy_bypass.join(", ");
        let override_str = cfg.override_script.clone();

        self.dns_local_input.update(cx, |tf, cx| tf.set_value(local_dns, cx));
        self.dns_remote_input.update(cx, |tf, cx| tf.set_value(remote_dns, cx));
        self.dns_fallback_input.update(cx, |tf, cx| tf.set_value(fallback_dns, cx));
        self.dns_fakeip_range_input.update(cx, |tf, cx| tf.set_value(fakeip_range, cx));
        self.mitm_hostnames_input.update(cx, |tf, cx| tf.set_value(mitm_hosts, cx));
        self.ponte_token_input.update(cx, |tf, cx| tf.set_value(ponte_tok, cx));
        self.tun_exclude_input.update(cx, |tf, cx| tf.set_value(tun_exc, cx));
        self.tun_bypass_ports_input.update(cx, |tf, cx| tf.set_value(tun_ports, cx));
        self.chaos_host_input.update(cx, |tf, cx| tf.set_value(chaos_host, cx));
        self.chaos_delay_input.update(cx, |tf, cx| tf.set_value(chaos_delay, cx));
        self.chaos_bw_input.update(cx, |tf, cx| tf.set_value(chaos_bw, cx));
        self.chaos_drop_input.update(cx, |tf, cx| tf.set_value(chaos_drop, cx));
        self.port_mixed_input.update(cx, |tf, cx| tf.set_value(p_mixed, cx));
        self.port_mitm_input.update(cx, |tf, cx| tf.set_value(p_mitm, cx));
        self.port_egress_input.update(cx, |tf, cx| tf.set_value(p_egress, cx));
        self.port_clash_input.update(cx, |tf, cx| tf.set_value(p_clash, cx));
        self.sys_bypass_input.update(cx, |tf, cx| tf.set_value(bypass_str, cx));
        self.override_script_input.update(cx, |tf, cx| tf.set_value(override_str, cx));
    }

    pub fn switch_profile(&mut self, id: &str, cx: &mut Context<Self>) {
        if self.profile_store.active_id == id {
            self.show_profile_menu = false;
            return;
        }
        let _ = self
            .profile_store
            .save_profile(&self.data_dir, &self.profile_store.active_id, &self.config);
        self.profile_store.active_id = id.to_string();
        let _ = self.profile_store.save(&self.data_dir);
        let was_proxy = self.config.proxy_enabled;
        let was_mitm = self.mitm_handle.is_some();
        let was_ponte = self.ponte_handle.is_some();
        self.config = self.profile_store.load_profile(&self.data_dir, id);
        self.config.proxy_enabled = was_proxy;
        self.config.mitm.enabled = was_mitm;
        self.config.ponte_enabled = was_ponte;
        self.sync_ui_theme();
        self.sync_config_inputs(cx);
        self.selected_app_rule_id = self.config.app_rules.first().map(|r| r.id.clone());
        self.show_profile_menu = false;
        self.log_hub.push(
            "System",
            LogLevel::Info,
            crate::i18n::t1("切换配置至 [{0}]", &(self.profile_store.active_name())),
        );
        self.status_banner = crate::i18n::t1("已切换配置: {0}", &(self.profile_store.active_name()));
        self.recompile();
    }

    pub fn create_new_profile(&mut self, cx: &mut Context<Self>) {
        let name = self.new_profile_input.read(cx).value().trim().to_string();
        if name.is_empty() {
            self.status_banner = crate::i18n::t("请输入新配置名称").into();
            return;
        }
        let seed = self.config.clone();
        if let Ok(entry) = self
            .profile_store
            .create_profile(&self.data_dir, &name, &seed)
        {
            self.new_profile_input.update(cx, |tf, cx| tf.clear(cx));
            self.show_profile_menu = false;
            self.status_banner = crate::i18n::t1("已创建并切换至配置: {0}", &(entry.name));
            self.recompile();
        }
    }

    pub fn delete_profile(&mut self, id: &str, cx: &mut Context<Self>) {
        if self.profile_store.delete_profile(&self.data_dir, id) {
            let was_proxy = self.config.proxy_enabled;
            let was_mitm = self.mitm_handle.is_some();
            let was_ponte = self.ponte_handle.is_some();
            self.config = self
                .profile_store
                .load_profile(&self.data_dir, &self.profile_store.active_id);
            self.config.proxy_enabled = was_proxy;
            self.config.mitm.enabled = was_mitm;
            self.config.ponte_enabled = was_ponte;
            self.sync_ui_theme();
            self.sync_config_inputs(cx);
            self.selected_app_rule_id = self.config.app_rules.first().map(|r| r.id.clone());
            self.status_banner = crate::i18n::t1("已删除配置，当前: {0}", &(self.profile_store.active_name()));
            self.recompile();
        } else {
            self.status_banner = crate::i18n::t("至少需要保留一个配置").into();
        }
    }

    // ---- Surge Modules ----

    pub fn toggle_module(&mut self, id: &str) {
        if let Some(m) = self.config.modules.iter_mut().find(|m| m.id == id) {
            m.enabled = !m.enabled;
            self.status_banner = crate::i18n::t2("模块 [{0}] 已{1}", &(m.name), &(if m.enabled { crate::i18n::t("启用") } else { crate::i18n::t("停用") }));
        }
        self.recompile();
    }

    pub fn add_custom_module(&mut self, cx: &mut Context<Self>) -> bool {
        let name = self.mod_name_input.read(cx).value().trim().to_string();
        let domain = self.mod_domain_input.read(cx).value().trim().to_string();
        if name.is_empty() || domain.is_empty() {
            self.status_banner = crate::i18n::t("请填写模块名称和匹配域名").into();
            return false;
        }
        self.config.modules.push(SurgeModule {
            id: Uuid::new_v4().to_string(),
            name: name.clone(),
            description: crate::i18n::t1("自定义直连模块: {0}", &(domain)),
            enabled: true,
            rules: vec![RouteRule {
                id: Uuid::new_v4().to_string(),
                kind: RuleKind::DomainSuffix,
                pattern: domain,
                target_outbound: "DIRECT".into(),
                note: name.clone(),
                enabled: true,
                source_id: None,
            }],
            rewrite_rules: Vec::new(),
            mitm_hostnames: Vec::new(),
            cron_scripts: Vec::new(),
        });
        self.mod_name_input.update(cx, |tf, cx| tf.clear(cx));
        self.mod_domain_input.update(cx, |tf, cx| tf.clear(cx));
        self.status_banner = crate::i18n::t1("已创建模块: {0}", &(name));
        self.recompile();
        true
    }

    pub fn import_sgmodule_input(&mut self, cx: &mut Context<Self>) {
        let raw = self.sgmodule_input.read(cx).value().trim().to_string();
        if raw.is_empty() {
            self.import_sample_sgmodule();
            return;
        }
        if raw.starts_with("http://") || raw.starts_with("https://") {
            if self.fetching_sgmodule {
                return;
            }
            self.fetching_sgmodule = true;
            self.status_banner = crate::i18n::t("正在拉取远程 .sgmodule 与关联 JS 脚本...").into();
            let proxy_candidates = self.subscription_proxy_candidates();
            let slot = Arc::clone(&self.sgmodule_fetch_result);
            self.tokio_rt.spawn(async move {
                let res = async {
                    let body = fetch_subscription_url(&raw, &proxy_candidates)
                        .await
                        .map_err(|e| e.to_string())?;
                    let mut module = parse_sgmodule(&body);
                    // Automatically download any referenced remote `script-path=https://...` scripts!
                    for rw in &mut module.rewrite_rules {
                        if rw.script.is_none() {
                            if let Some(url) = rw.script_url.clone() {
                                if let Ok(js) =
                                    fetch_subscription_url(&url, &proxy_candidates).await
                                {
                                    rw.script = Some(js);
                                }
                            }
                        }
                    }
                    for cs in &mut module.cron_scripts {
                        if cs.script.trim().is_empty() {
                            if let Some(url) = cs.script_url.clone() {
                                if let Ok(js) =
                                    fetch_subscription_url(&url, &proxy_candidates).await
                                {
                                    cs.script = js;
                                }
                            }
                        }
                    }
                    Ok::<SurgeModule, String>(module)
                }
                .await;
                if let Ok(mut g) = slot.write() {
                    *g = Some(res);
                }
            });
            self.sgmodule_input.update(cx, |tf, cx| tf.clear(cx));
            return;
        }
        let module = parse_sgmodule(&raw);
        let mname = module.name.clone();
        let rc = module.rules.len();
        let rwc = module.rewrite_rules.len();
        let hc = module.mitm_hostnames.len();
        self.config.modules.insert(0, module);
        self.sgmodule_input.update(cx, |tf, cx| tf.clear(cx));
        self.log_hub.push(
            "System",
            LogLevel::Info,
            crate::i18n::tf(
                "导入 .sgmodule [{0}] (规则 {1} / 改写 {2} / Hostname {3})",
                &[&mname, &rc.to_string(), &rwc.to_string(), &hc.to_string()],
            ),
        );
        self.status_banner = crate::i18n::t1("已导入 Surge 模块: {0}", &(mname));
        self.recompile();
    }

    pub fn toggle_ponte(&mut self) {
        if let Some(h) = self.ponte_handle.take() {
            h.stop();
            self.config.ponte_enabled = false;
            self.status_banner = crate::i18n::t("Ponte 远程穿透服务已停止").into();
            self.recompile();
            return;
        }
        let addr = SocketAddr::from(([0, 0, 0, 0], self.config.ponte_port));
        let token = self.config.ponte_token.clone();
        let log_hub = Some(Arc::clone(&self.log_hub));
        match self.tokio_rt.block_on(start_ponte_server(PonteConfig {
            bind_addr: addr,
            token,
            log_hub,
        })) {
            Ok(h) => {
                let bound = h.local_addr();
                self.ponte_handle = Some(h);
                self.config.ponte_enabled = true;
                self.status_banner = crate::i18n::t1("Ponte 远程穿透运行中: {0}", &(bound));
                self.recompile();
            }
            Err(e) => {
                self.config.ponte_enabled = false;
                self.status_banner = crate::i18n::t1("启动 Ponte 失败: {0}", &(e));
            }
        }
    }

    pub fn save_ponte_token(&mut self, cx: &Context<Self>) {
        let tok = self.ponte_token_input.read(cx).value().trim().to_string();
        if tok.is_empty() {
            self.status_banner = crate::i18n::t("Token 不能为空").into();
            return;
        }
        self.config.ponte_token = tok;
        if self.ponte_handle.is_some() {
            self.toggle_ponte();
            self.toggle_ponte();
        }
        self.status_banner = crate::i18n::t("Ponte Token 已保存").into();
        self.recompile();
    }

    pub fn refresh_lan_devices(&mut self) {
        self.lan_ip = detect_lan_ipv4();
        self.lan_devices = list_lan_devices();
        self.gateway_enabled = is_ip_forwarding_enabled();
        self.status_banner = crate::i18n::t1("已扫描局域网，发现 {0} 台设备", &(self.lan_devices.len()));
    }

    pub fn toggle_gateway_mode(&mut self) {
        let next = !self.gateway_enabled;
        let slot = Arc::clone(&self.os_action_result);
        self.tokio_rt.spawn_blocking(move || {
            let msg = match set_gateway_mode_interactive(next) {
                Ok(ok) => ok,
                Err(e) => crate::i18n::t1("网关模式切换失败: {0}", &(e)),
            };
            if let Ok(mut g) = slot.write() {
                *g = Some((msg, true));
            }
        });
        self.status_banner = crate::i18n::t("请在管理员授权弹窗中确认网关路由设置...").into();
    }

    pub fn add_cron_script(&mut self, cx: &mut Context<Self>) -> bool {
        let name = self.cron_name_input.read(cx).value().trim().to_string();
        let script = self.cron_script_input.read(cx).value().trim().to_string();
        if name.is_empty() || script.is_empty() {
            self.status_banner = crate::i18n::t("请填写定时脚本名称和 JS 代码").into();
            return false;
        }
        self.config.cron_scripts.insert(
            0,
            CronScript {
                id: format!("cron-{}", &Uuid::new_v4().to_string()[..8]),
                name: name.clone(),
                enabled: true,
                interval_secs: 300,
                script,
                script_url: None,
                last_run: String::new(),
                last_output: String::new(),
            },
        );
        self.cron_name_input.update(cx, |tf, cx| tf.clear(cx));
        self.status_banner = crate::i18n::t1("已添加定时脚本: {0}", &(name));
        self.recompile();
        true
    }

    pub fn toggle_cron_script(&mut self, id: &str) {
        if let Some(c) = self.config.cron_scripts.iter_mut().find(|c| c.id == id) {
            c.enabled = !c.enabled;
        }
        self.recompile();
    }

    pub fn delete_cron_script(&mut self, id: &str) {
        self.config.cron_scripts.retain(|c| c.id != id);
        self.recompile();
    }

    pub fn run_cron_script_now(&mut self, id: &str) {
        let found = self
            .config
            .cron_scripts
            .iter()
            .find(|c| c.id == id)
            .cloned()
            .or_else(|| {
                self.config
                    .modules
                    .iter()
                    .flat_map(|m| m.cron_scripts.iter())
                    .find(|c| c.id == id)
                    .cloned()
            });
        let Some(c) = found else {
            return;
        };
        let kv_path = self.data_dir.join("js-kv-store.json");
        let log_hub = Arc::clone(&self.log_hub);
        let slot = Arc::clone(&self.cron_result_slot);
        let cid = c.id.clone();
        let cname = c.name.clone();
        let script = c.script.clone();
        self.tokio_rt.spawn_blocking(move || {
            let ts = chrono::Local::now().format("%H:%M:%S").to_string();
            let output = match run_surge_js_cron(&script, Some(&kv_path)) {
                Ok(out) => {
                    for l in &out.logs {
                        log_hub.push("JS", LogLevel::Info, format!("[Cron:{}] {}", cname, l));
                    }
                    for (t, s, b) in &out.notifications {
                        log_hub.push("JS", LogLevel::Info, crate::i18n::t3("[通知:{0}] {1} {2}", &(t), &(s), &(b)));
                    }
                    if out.logs.is_empty() {
                        crate::i18n::t("执行成功 (无日志输出)").into()
                    } else {
                        out.logs.join(" | ")
                    }
                }
                Err(e) => {
                    log_hub.push("JS", LogLevel::Error, format!("[Cron:{}] {}", cname, e));
                    crate::i18n::t1("错误: {0}", &(e))
                }
            };
            if let Ok(mut g) = slot.write() {
                g.push((cid, ts, output));
            }
        });
        self.status_banner = crate::i18n::t1("正在执行定时脚本: {0}", &(c.name));
    }

    pub fn import_sample_sgmodule(&mut self) {
        let sample = r#"
#!name=Surge 演示增强模块
#!desc=含 URL 重写、Header 改写、JS 改包与 MITM Hostname 排除
[Rule]
DOMAIN-SUFFIX,analytics.example.com,REJECT
[URL Rewrite]
^https?://old\.example\.com/(.*)$ https://new.example.com/$1 302
[MITM]
hostname = %APPEND% api.example.com, -*.apple.com
"#;
        let module = parse_sgmodule(sample);
        let mname = module.name.clone();
        self.config.modules.insert(0, module);
        self.status_banner = crate::i18n::t1("已导入示例 Surge 模块: {0}", &(mname));
        self.recompile();
    }

    pub fn toggle_allow_lan(&mut self) {
        self.config.allow_lan = !self.config.allow_lan;
        self.lan_ip = detect_lan_ipv4();
        let was_mitm = self.mitm_handle.is_some();
        if was_mitm {
            self.toggle_mitm();
            self.toggle_mitm();
        }
        self.status_banner = if self.config.allow_lan {
            crate::i18n::t2("局域网共享已开启 ({0}:{1})", &(self.lan_ip.as_deref().unwrap_or("0.0.0.0")), &(self.config.mixed_port))
        } else {
            crate::i18n::t("局域网共享已关闭 (仅限本机 127.0.0.1)").into()
        };
        self.recompile();
    }

    pub fn save_mitm_hostnames(&mut self, cx: &Context<Self>) {
        let raw = self.mitm_hostnames_input.read(cx).value().to_string();
        let list: Vec<String> = raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self.config.mitm.hostnames = list;
        self.status_banner = crate::i18n::t1("已更新 MITM Hostname 规则 ({0} 项，负规则自动 TLS 透传)", &(self.config.mitm.hostnames.len()));
        self.recompile();
    }

    pub fn delete_module(&mut self, id: &str) {
        self.config.modules.retain(|m| m.id != id);
        self.status_banner = crate::i18n::t("已移除模块").into();
        self.recompile();
    }

    // ---- Core Proxy & OS Integration ----

    pub fn set_mode(&mut self, mode: ProxyMode) {
        self.config.mode = mode;
        self.exit_ip_info = None;
        self.full_exit_report = None;
        self.status_banner = crate::i18n::t1("出站模式已切换为: {0}", &(crate::i18n::proxy_mode_label(mode)));
        self.recompile();
        if self.config.proxy_enabled && self.config.auto_close_connections_on_switch {
            let addr = self.clash_controller_addr();
            self.tokio_rt.spawn(async move {
                let _ = close_connection(&addr, None).await;
            });
            self.pending_exit_recheck_at = Some(Instant::now() + Duration::from_millis(400));
        }
    }

    pub fn toggle_unified_delay(&mut self) {
        self.config.unified_delay = !self.config.unified_delay;
        let msg = if self.config.unified_delay {
            crate::i18n::t("已开启统一延迟 (Unified Delay)：剔除首次握手开销，测速更贴近真实 RTT")
        } else {
            crate::i18n::t("已关闭统一延迟：使用 Clash API 原始 URL-Test 延迟")
        };
        self.push_toast(ToastLevel::Info, msg);
        self.recompile_inner(false);
    }

    pub fn toggle_auto_close_connections_on_switch(&mut self) {
        self.config.auto_close_connections_on_switch = !self.config.auto_close_connections_on_switch;
        let msg = if self.config.auto_close_connections_on_switch {
            crate::i18n::t("已开启：切换节点/模式时自动断开旧连接")
        } else {
            crate::i18n::t("已关闭：切换节点/模式时保留旧连接")
        };
        self.push_toast(ToastLevel::Info, msg);
        self.recompile_inner(false);
    }

    pub fn toggle_show_menubar_speed(&mut self) {
        self.config.ui.show_menubar_speed = !self.config.ui.show_menubar_speed;
        let msg = if self.config.ui.show_menubar_speed {
            crate::i18n::t("已在顶部菜单栏固定等宽显示实时网速")
        } else {
            crate::i18n::t("已隐藏顶部菜单栏网速（仅显示图标）")
        };
        self.push_toast(ToastLevel::Info, msg);
        if let Some(mb) = &self.menubar {
            let show_speed = self.config.ui.show_menubar_speed;
            let speed = if show_speed && self.config.proxy_enabled {
                format!(
                    "↓{} ↑{}",
                    format_compact_rate(self.down_speed_bps),
                    format_compact_rate(self.up_speed_bps)
                )
            } else {
                String::new()
            };
            mb.update(
                &speed,
                self.config.proxy_enabled,
                self.mitm_handle.is_some(),
                self.config.mode,
                self.config.theme_light,
                show_speed,
            );
        }
        self.recompile_inner(false);
    }

    pub fn toggle_proxy(&mut self) {
        // Starting in pure TUN mode must NEVER silently turn on OS system proxy.
        let apply_os_proxy = self.config.inbound_mode != InboundMode::Tun;
        self.toggle_proxy_inner(apply_os_proxy);
    }

    fn toggle_proxy_inner(&mut self, sync_system_proxy: bool) {
        self.config.proxy_enabled = !self.config.proxy_enabled;
        let enable = self.config.proxy_enabled;
        self.egress_socks_enabled
            .store(enable, std::sync::atomic::Ordering::Relaxed);
        let (compiled_val, compiled_str) = self.compile_effective_config();
        self.compiled_json = compiled_str.clone();
        if enable {
            self.has_conn_baseline = false;
            self.proxy_started_at = Some(Instant::now());
            self.last_reloaded_json = compiled_str;
        } else {
            self.has_conn_baseline = false;
            self.proxy_started_at = None;
            self.last_reloaded_json.clear();
        }

        let port = self.config.mixed_port;
        let bypass = self.config.system_proxy_bypass.clone();
        let should_apply_sys_proxy = enable
            && sync_system_proxy
            && matches!(
                self.config.inbound_mode,
                InboundMode::SystemProxy | InboundMode::Mixed
            );
        if !enable && self.system_proxy_applied {
            self.system_proxy_applied = false;
            sync_sys_proxy_lockfile(&self.data_dir, false, port);
            let os_slot = Arc::clone(&self.os_action_result);
            self.tokio_rt.spawn_blocking(move || {
                if let Ok(ok) = apply_system_proxy_with_bypass("127.0.0.1", port, false, &bypass) {
                    if let Ok(mut g) = os_slot.write() {
                        *g = Some((ok, false));
                    }
                }
            });
        }

        let sup = Arc::clone(&self.supervisor);
        let msg_slot = Arc::clone(&self.proxy_runtime_msg);
        let op_gen = self
            .proxy_op_gen
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        let op_gen_ref = Arc::clone(&self.proxy_op_gen);
        let bypass_for_start = self.config.system_proxy_bypass.clone();
        let data_dir_for_start = self.data_dir.clone();

        self.tokio_rt.spawn(async move {
            let (message, failed) = if DaemonClient::is_available() {
                let req = if enable {
                    DaemonRequest::Start {
                        singbox_config: compiled_val.clone(),
                    }
                } else {
                    DaemonRequest::Stop
                };
                match DaemonClient::send(&req).await {
                    Ok(resp) => match resp {
                        DaemonResponse::Ok { message } => (format!("[Daemon] {}", message), false),
                        DaemonResponse::Error { message } => {
                            (crate::i18n::t1("[Daemon 错误] {0}", &(strip_ansi_codes(&message))), enable)
                        }
                        DaemonResponse::Status(_) => (crate::i18n::t("Daemon 状态已更新").into(), false),
                        DaemonResponse::Packets { .. } => (crate::i18n::t("Daemon 抓包队列已更新").into(), false),
                    },
                    Err(e) => {
                        let mut guard = sup.lock().await;
                        if enable {
                            match guard.start(&compiled_val).await {
                                Ok(()) => (crate::i18n::t("sing-box 已启动并接管流量").to_string(), false),
                                Err(err) => (strip_ansi_codes(&format!("{}; {}", e, err)), true),
                            }
                        } else {
                            guard.stop().await;
                            (crate::i18n::t("sing-box 已停止").to_string(), false)
                        }
                    }
                }
            } else {
                let mut guard = sup.lock().await;
                if enable {
                    match guard.start(&compiled_val).await {
                        Ok(()) => (crate::i18n::t("sing-box 已启动并接管流量").to_string(), false),
                        Err(err) => (strip_ansi_codes(&err.to_string()), true),
                    }
                } else {
                    guard.stop().await;
                    (crate::i18n::t("sing-box 已停止").to_string(), false)
                }
            };

            // Ignore stale completion if user rapidly toggled again while in flight.
            if op_gen_ref.load(std::sync::atomic::Ordering::SeqCst) != op_gen {
                if enable && !failed {
                    sup.lock().await.stop().await;
                }
                return;
            }

            // Strictly serialize OS system proxy AFTER core start succeeds (eliminates startup race!).
            if enable && !failed {
                if should_apply_sys_proxy {
                    let bp = bypass_for_start.clone();
                    let sys_res = tokio::task::spawn_blocking(move || {
                        apply_system_proxy_with_bypass("127.0.0.1", port, true, &bp)
                    })
                    .await;
                    if matches!(sys_res, Ok(Ok(_))) {
                        sync_sys_proxy_lockfile(&data_dir_for_start, true, port);
                    }
                }
                if DaemonClient::is_available() {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    if op_gen_ref.load(std::sync::atomic::Ordering::SeqCst) == op_gen {
                        let _ = DaemonClient::send(&DaemonRequest::StartSniff {
                            interface: String::new(),
                        })
                        .await;
                    }
                }
            } else if enable && failed {
                let bp = bypass_for_start.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = apply_system_proxy_with_bypass("127.0.0.1", port, false, &bp);
                })
                .await;
                sync_sys_proxy_lockfile(&data_dir_for_start, false, port);
            }

            if let Ok(mut slot) = msg_slot.write() {
                *slot = Some((message, failed));
            }
        });

        self.status_banner = if enable {
            crate::i18n::t("正在启动 sing-box 核心...").into()
        } else {
            self.active_connections.clear();
            self.last_conn_bytes.clear();
            self.utun_sniffer_active = false;
            self.utun_sniffer_iface.clear();
            self.up_speed_bps = 0;
            self.down_speed_bps = 0;
            crate::i18n::t("正在停止 sing-box 核心...").into()
        };
        // Pass false to avoid firing a redundant hot-reload right after start/stop!
        self.recompile_inner(false);
    }

    pub fn toggle_system_proxy_os(&mut self) {
        let next = !self.system_proxy_applied;
        if next && !self.config.proxy_enabled {
            // Never auto-enable TUN when the user only clicked System Proxy!
            self.config.inbound_mode = InboundMode::SystemProxy;
            self.toggle_proxy_inner(true);
            return;
        }
        if next && self.config.proxy_enabled && self.config.inbound_mode == InboundMode::Tun {
            self.config.inbound_mode = InboundMode::Mixed;
            self.recompile();
        }
        let port = self.config.mixed_port;
        let bypass = self.config.system_proxy_bypass.clone();
        let data_dir = self.data_dir.clone();
        match apply_system_proxy_with_bypass("127.0.0.1", port, next, &bypass) {
            Ok(ok) => {
                self.system_proxy_applied = next;
                sync_sys_proxy_lockfile(&data_dir, next, port);
                if !next && self.config.inbound_mode == InboundMode::Mixed {
                    // Turning off System Proxy while in Mixed keeps pure TUN intact.
                    self.config.inbound_mode = InboundMode::Tun;
                    self.recompile();
                }
                self.status_banner = ok.clone();
                self.log_hub.push("System", LogLevel::Info, ok);
            }
            Err(e) => {
                self.system_proxy_applied = false;
                sync_sys_proxy_lockfile(&data_dir, false, port);
                let msg = crate::i18n::t1("系统代理操作失败: {0}", &(e));
                self.status_banner = msg.clone();
                self.push_toast(ToastLevel::Error, msg);
            }
        }
    }

    pub fn install_daemon_helper(&mut self) {
        let slot = Arc::clone(&self.os_action_result);
        self.tokio_rt.spawn_blocking(move || {
            let msg = match install_daemon_interactive() {
                Ok(ok) => ok,
                Err(e) => crate::i18n::t1("Helper 安装未完成: {0}", &(e)),
            };
            if let Ok(mut g) = slot.write() {
                *g = Some((msg, true));
            }
        });
        self.status_banner = crate::i18n::t("请在系统管理员授权弹窗中确认安装 Helper 守护进程...").into();
    }

    pub fn run_diagnostics(&mut self, cx: &Context<Self>) {
        let host = self.diag_host_input.read(cx).value().trim().to_string();
        if host.is_empty() {
            self.diag_output = crate::i18n::t("请输入要诊断的域名或 IP 地址").into();
            return;
        }
        self.diag_running = true;
        self.status_banner = crate::i18n::t1("正在诊断 {0} ...", &(host));
        let slot = Arc::clone(&self.diag_result_slot);
        self.tokio_rt.spawn_blocking(move || {
            let report = run_network_diagnostics(&host);
            if let Ok(mut g) = slot.write() {
                *g = Some(report);
            }
        });
    }

    pub fn install_ca_cert(&mut self) {
        let Some(ca) = &self.ca else {
            self.status_banner = crate::i18n::t("CA 证书尚未初始化").into();
            return;
        };
        let path = ca.cert_path().to_path_buf();
        let slot = Arc::clone(&self.os_action_result);
        self.tokio_rt.spawn_blocking(move || {
            let msg = match install_ca_cert_interactive(&path) {
                Ok(ok) => ok,
                Err(e) => crate::i18n::t1("CA 安装未完成: {0}", &(e)),
            };
            if let Ok(mut g) = slot.write() {
                *g = Some((msg, true));
            }
        });
        self.status_banner = crate::i18n::t("请在系统弹出的授权框中确认安装 CA...").into();
    }

    pub fn export_captures_har(&mut self, cx: &mut Context<Self>) {
        let entries = self.captured_entries();
        if entries.is_empty() {
            self.status_banner = crate::i18n::t("当前没有可导出的抓包记录").into();
            return;
        }
        let dir = self.data_dir.join("exports");
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join(format!(
            "netprism-{}.har",
            chrono::Local::now().format("%Y%m%d-%H%M%S")
        ));
        let har = export_har(&entries);
        match std::fs::write(&file, har) {
            Ok(()) => {
                let p = file.display().to_string();
                cx.write_to_clipboard(ClipboardItem::new_string(p.clone()));
                self.status_banner = crate::i18n::t1("已导出 HAR 1.2 并复制路径: {0}", &(p));
            }
            Err(e) => {
                self.status_banner = crate::i18n::t1("导出 HAR 失败: {0}", &(e));
            }
        }
    }

    pub fn kill_connection(&mut self, id: &str) {
        let id_owned = id.to_string();
        let addr = self.clash_controller_addr();
        self.tokio_rt.spawn(async move {
            let _ = close_connection(&addr, Some(&id_owned)).await;
        });
        self.active_connections.retain(|c| c.id != id);
        self.status_banner = crate::i18n::t("已断开指定连接").into();
    }

    pub fn kill_all_connections(&mut self) {
        let addr = self.clash_controller_addr();
        self.tokio_rt.spawn(async move {
            let _ = close_connection(&addr, None).await;
        });
        self.active_connections.clear();
        self.status_banner = crate::i18n::t("已断开全部活跃连接").into();
    }

    pub fn set_inbound_mode(&mut self, mode: InboundMode) {
        self.config.inbound_mode = mode;
        self.status_banner = crate::i18n::t1("入站模式: {0}", &(crate::i18n::inbound_mode_label(mode)));
        self.recompile();
    }

    pub fn toggle_tun(&mut self) {
        let currently_tun = matches!(
            self.config.inbound_mode,
            InboundMode::Tun | InboundMode::Mixed
        );
        if currently_tun {
            if self.system_proxy_applied {
                self.set_inbound_mode(InboundMode::SystemProxy);
                self.push_toast(
                    ToastLevel::Info,
                    crate::i18n::t("已关闭 TUN 虚拟网卡，保持系统代理运行"),
                );
            } else {
                self.config.inbound_mode = InboundMode::SystemProxy;
                if self.config.proxy_enabled {
                    self.toggle_proxy_inner(false);
                } else {
                    self.recompile();
                }
                self.push_toast(ToastLevel::Info, crate::i18n::t("已关闭 TUN 虚拟网卡"));
            }
            return;
        }
        #[cfg(target_os = "macos")]
        {
            self.daemon_installed = is_daemon_installed();
            if !self.daemon_installed {
                self.push_toast(
                    ToastLevel::Warn,
                    crate::i18n::t("TUN 增强模式需先安装 Helper 守护进程，正在拉起管理员授权..."),
                );
                self.install_daemon_helper();
                return;
            }
        }
        let target_mode = if self.system_proxy_applied {
            InboundMode::Mixed
        } else {
            InboundMode::Tun
        };
        if !self.config.proxy_enabled {
            self.config.inbound_mode = target_mode;
            // CRITICAL: never touch OS system proxy when starting pure TUN!
            self.toggle_proxy_inner(false);
        } else {
            self.set_inbound_mode(target_mode);
        }
        let msg = if target_mode == InboundMode::Mixed {
            crate::i18n::t("已开启 TUN + 系统代理混合接管模式")
        } else {
            crate::i18n::t("已开启纯 TUN 虚拟网卡接管模式（未修改系统代理）")
        };
        self.push_toast(ToastLevel::Success, msg);
    }

    pub fn run_proxy_self_check(&mut self) {
        if self.self_check_running {
            return;
        }
        self.self_check_running = true;
        let slot = Arc::clone(&self.self_check_slot);
        let sup = Arc::clone(&self.supervisor);
        let mixed_port = self.config.mixed_port;
        let clash_addr = self.clash_controller_addr();
        let inbound_mode = self.config.inbound_mode;
        let daemon_inst = is_daemon_installed();
        let ca_ok = is_ca_trusted();
        let nic = active_proxy_service_name();

        self.tokio_rt.spawn(async move {
            let mut items = Vec::new();

            // 1. sing-box core status
            let (core_ok, core_detail) = if DaemonClient::is_available() {
                match DaemonClient::send(&DaemonRequest::Status).await {
                    Ok(DaemonResponse::Status(st)) => (
                        st.running,
                        if st.running {
                            crate::i18n::t1("Daemon 运行中 (PID {0})", &format!("{:?}", st.pid))
                        } else {
                            st.last_error.unwrap_or_else(|| crate::i18n::t("Daemon 未启动核心").into())
                        },
                    ),
                    _ => (false, crate::i18n::t("Daemon 通信失败").into()),
                }
            } else {
                let st = sup.lock().await.status();
                (
                    st.running,
                    if st.running {
                        format!("运行中 (PID {:?})", st.pid)
                    } else {
                        st.last_error.unwrap_or_else(|| crate::i18n::t("未启动").into())
                    },
                )
            };
            items.push(SelfCheckItem {
                label: crate::i18n::t("sing-box 核心").into(),
                ok: core_ok,
                detail: core_detail,
            });

            // 2. Mixed port reachability
            let mixed_ok = tokio::time::timeout(
                Duration::from_millis(800),
                TcpStream::connect(("127.0.0.1", mixed_port)),
            )
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false);
            items.push(SelfCheckItem {
                label: crate::i18n::t1("代理端口 :{0}", &(mixed_port)),
                ok: mixed_ok,
                detail: if mixed_ok { crate::i18n::t("监听正常").into() } else { crate::i18n::t("未监听").into() },
            });

            // 3. Clash API & active Proxy selection
            let (api_ok, api_detail) = match fetch_proxy_group_now(&clash_addr).await {
                Ok(map) => {
                    let sel = map
                        .get("Proxy")
                        .cloned()
                        .unwrap_or_else(|| crate::i18n::t("已连接").into());
                    (true, format!("Proxy → {}", sel))
                }
                Err(_) => (false, crate::i18n::t("控制端不可达").into()),
            };
            items.push(SelfCheckItem {
                label: crate::i18n::t("Clash 控制端").into(),
                ok: api_ok,
                detail: api_detail,
            });

            // 4. Active NIC & OS Proxy / TUN Helper
            let sys_ok = is_system_proxy_enabled_for("127.0.0.1", mixed_port)
                || (matches!(inbound_mode, InboundMode::Tun | InboundMode::Mixed) && daemon_inst);
            items.push(SelfCheckItem {
                label: crate::i18n::t1("系统接入 ({0})", &(nic)),
                ok: sys_ok,
                detail: if is_system_proxy_enabled_for("127.0.0.1", mixed_port) {
                    crate::i18n::t("系统代理已生效").into()
                } else if daemon_inst {
                    crate::i18n::t("TUN Helper 就绪").into()
                } else {
                    crate::i18n::t("未开启系统代理").into()
                },
            });

            // 5. CA Trust
            items.push(SelfCheckItem {
                label: "HTTPS CA".into(),
                ok: ca_ok,
                detail: if ca_ok { crate::i18n::t("已信任").into() } else { crate::i18n::t("未信任").into() },
            });

            if let Ok(mut g) = slot.write() {
                *g = Some(items);
            }
        });
    }

    pub fn toggle_rewrite_global(&mut self) {
        self.config.rewrite_enabled = !self.config.rewrite_enabled;
        self.status_banner = if self.config.rewrite_enabled {
            crate::i18n::t("全局改包 (Rewrite / Map Local) 已开启").into()
        } else {
            crate::i18n::t("全局改包已暂停（规则保留）").into()
        };
        self.recompile();
    }

    pub fn toggle_fake_ip(&mut self) {
        self.config.dns.fake_ip_enabled = !self.config.dns.fake_ip_enabled;
        self.status_banner = if self.config.dns.fake_ip_enabled {
            crate::i18n::t("Fake-IP 已开启").into()
        } else {
            crate::i18n::t("Fake-IP 已关闭").into()
        };
        self.recompile();
    }

    pub fn toggle_bypass_cn_dns(&mut self) {
        self.config.dns.bypass_cn_dns = !self.config.dns.bypass_cn_dns;
        self.status_banner = crate::i18n::t1("国内域名走本地 DNS: {0}", &(if self.config.dns.bypass_cn_dns {
                "ON"
            } else {
                "OFF"
            }));
        self.recompile();
    }

    pub fn set_dns_strategy(&mut self, strategy: DnsStrategy) {
        self.config.dns.strategy = strategy;
        self.status_banner = crate::i18n::t1("DNS 解析策略: {0}", &(strategy.label()));
        self.recompile();
    }

    pub fn toggle_quic_downgrade(&mut self) {
        self.config.mitm.quic_downgrade = !self.config.mitm.quic_downgrade;
        self.status_banner = crate::i18n::t1("抓包应用 QUIC (UDP 443) 降级: {0}", &(if self.config.mitm.quic_downgrade {
                "ON"
            } else {
                "OFF"
            }));
        self.recompile();
    }

    pub fn toggle_capture_all_http(&mut self) {
        self.config.mitm.capture_all_http = !self.config.mitm.capture_all_http;
        self.status_banner = if self.config.mitm.capture_all_http {
            crate::i18n::t("已开启全局 HTTP/HTTPS 解密抓包（已自动排除游戏直通规则与自身进程）").into()
        } else {
            crate::i18n::t("已切换为仅对勾选「抓包 ON」的应用解密").into()
        };
        self.recompile();
    }

    pub fn toggle_mitm(&mut self) {
        if self.mitm_handle.is_some() {
            if let Some(handle) = self.mitm_handle.take() {
                handle.stop();
            }
            if let Some(dns_h) = self.dns_capture_handle.take() {
                dns_h.stop();
            }
            self.config.mitm.enabled = false;
            self.pending_breakpoints.clear();
            self.last_bp_count = 0;
            self.status_banner = crate::i18n::t("全协议抓包引擎已停止").into();
            self.recompile();
            return;
        }

        let Some(ca) = self.ca.clone() else {
            self.status_banner = crate::i18n::t1("无法启动 MITM：CA 初始化失败 ({0})", &(self.ca_error.as_deref().unwrap_or("unknown")));
            return;
        };

        let bind_addr = if self.config.allow_lan {
            SocketAddr::from(([0, 0, 0, 0], self.config.mitm.listen_port))
        } else {
            SocketAddr::from(([127, 0, 0, 1], self.config.mitm.listen_port))
        };
        let store = Arc::clone(&self.capture_store);
        let rules = Arc::clone(&self.rewrite_rules);
        let breakpoints = Arc::clone(&self.breakpoint_rules);
        let breakpoint_hub = Arc::clone(&self.breakpoint_hub);

        let egress_socks_addr = self
            .singbox_path
            .as_ref()
            .map(|_| SocketAddr::from(([127, 0, 0, 1], self.config.mitm.egress_socks_port)));

        let res = self.tokio_rt.block_on(start_mitm_server(MitmServerConfig {
            bind_addr,
            ca,
            store,
            rules,
            breakpoints,
            breakpoint_hub,
            egress_socks_addr,
            egress_socks_enabled: Some(Arc::clone(&self.egress_socks_enabled)),
            route_config: Some(Arc::clone(&self.shared_route_config)),
            events_tx: None,
            log_hub: Some(Arc::clone(&self.log_hub)),
            kv_path: Some(self.data_dir.join("js-kv-store.json")),
        }));

        match res {
            Ok(handle) => {
                let addr = handle.local_addr();
                self.mitm_handle = Some(handle);
                // Also launch the UDP DNS capture forwarder on `dns_capture_port`.
                let dns_bind = if self.config.allow_lan {
                    SocketAddr::from(([0, 0, 0, 0], self.config.mitm.dns_capture_port))
                } else {
                    SocketAddr::from(([127, 0, 0, 1], self.config.mitm.dns_capture_port))
                };
                let up_dns: SocketAddr = self
                    .config
                    .dns
                    .local_dns
                    .parse::<std::net::IpAddr>()
                    .map(|ip| SocketAddr::new(ip, 53))
                    .unwrap_or_else(|_| SocketAddr::from(([223, 5, 5, 5], 53)));
                if let Ok(dh) = self.tokio_rt.block_on(start_dns_capture_server(
                    dns_bind,
                    up_dns,
                    Arc::clone(&self.capture_store),
                    Some(Arc::clone(&self.log_hub)),
                )) {
                    self.dns_capture_handle = Some(dh);
                }
                self.config.mitm.enabled = true;
                let has_app_mitm = self
                    .config
                    .app_rules
                    .iter()
                    .any(|r| r.enabled && r.mitm_enabled);
                let mut auto_global_note = "";
                if !has_app_mitm && !self.config.mitm.capture_all_http {
                    self.config.mitm.capture_all_http = true;
                    auto_global_note = crate::i18n::t("（已自动启用全局 HTTP/S 解密）");
                }
                self.status_banner = crate::i18n::t3("全协议抓包运行中: HTTP/SOCKS5 {0} · DNS :{1}{2}", &(addr), &(self.config.mitm.dns_capture_port), &(auto_global_note));
                self.recompile();
            }
            Err(err) => {
                self.config.mitm.enabled = false;
                self.status_banner = crate::i18n::t1("启动抓包引擎失败: {0}", &(err));
            }
        }
    }

    pub fn reset_to_clean_config(&mut self, cx: &mut Context<Self>) {
        if let Some(handle) = self.mitm_handle.take() {
            handle.stop();
        }
        if let Some(dns_h) = self.dns_capture_handle.take() {
            dns_h.stop();
        }
        if let Some(ph) = self.ponte_handle.take() {
            ph.stop();
        }
        if let Some(wh) = self.ws_handle.take() {
            wh.stop();
        }
        if let Some(sh) = self.sse_handle.take() {
            sh.stop();
        }
        if let Some(lh) = self.local_srv_handle.take() {
            lh.stop();
        }
        if self.config.proxy_enabled || self.system_proxy_applied {
            if self.config.proxy_enabled {
                self.toggle_proxy();
            } else {
                self.system_proxy_applied = false;
                sync_sys_proxy_lockfile(&self.data_dir, false, self.config.mixed_port);
                let _ = apply_system_proxy_with_bypass("127.0.0.1", self.config.mixed_port, false, &self.config.system_proxy_bypass);
            }
        }
        self.pending_sub_refresh_ids.clear();
        self.active_connections.clear();
        self.node_sub_filter = None;
        self.pending_breakpoints.clear();
        self.last_bp_count = 0;
        self.config = AppConfig::clean_default();
        self.rule_eval_result = None;
        self.selected_app_rule_id = None;
        self.sync_ui_theme();
        self.sync_config_inputs(cx);
        self.status_banner = crate::i18n::t("已重置为纯净默认配置（无任何预设示例数据）").into();
        self.log_hub.push("System", LogLevel::Info, crate::i18n::t("配置已重置为纯净默认状态"));
        self.recompile();
    }

    pub fn send_demo_capture_request(&mut self) {
        if self.mitm_handle.is_none() {
            self.toggle_mitm();
            if self.mitm_handle.is_none() {
                return;
            }
        }
        let port = self.config.mitm.listen_port;
        self.tokio_rt.spawn(async move {
            if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)).await {
                let req = "GET http://example.invalid/mock/config HTTP/1.1\r\nHost: example.invalid\r\nUser-Agent: NetPrism-SelfTest/1.0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(req.as_bytes()).await;
                let mut buf = vec![0u8; 4096];
                let _ = stream.read(&mut buf).await;
            }
        });
        self.status_banner = crate::i18n::t("已发送测试请求 -> /mock/config").into();
    }

    pub fn send_demo_breakpoint_request(&mut self) {
        if let Some(bp) = self
            .config
            .breakpoint_rules
            .iter_mut()
            .find(|r| r.path_contains == "/mock/bp")
        {
            bp.enabled = true;
        }
        self.recompile();
        if self.mitm_handle.is_none() {
            self.toggle_mitm();
            if self.mitm_handle.is_none() {
                return;
            }
        }
        let port = self.config.mitm.listen_port;
        self.capture_sub_tab = CaptureSubTab::Breakpoints;
        self.tokio_rt.spawn(async move {
            if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)).await {
                let req = "GET http://example.invalid/mock/bp HTTP/1.1\r\nHost: example.invalid\r\nUser-Agent: NetPrism-BreakpointTest/1.0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(req.as_bytes()).await;
                let mut buf = vec![0u8; 4096];
                let _ = stream.read(&mut buf).await;
            }
        });
        self.status_banner = crate::i18n::t("已触发断点测试请求 -> /mock/bp（请在下方处理）").into();
    }

    pub fn resolve_breakpoint(&mut self, id: u64, action: BreakpointAction) {
        let ok = self.breakpoint_hub.resolve(id, action);
        if ok {
            self.pending_breakpoints = self.breakpoint_hub.list_pending();
            self.last_bp_count = self.pending_breakpoints.len();
            self.status_banner = crate::i18n::t1("断点请求 #{0} 已处理", &(id));
        }
    }

    pub fn add_breakpoint_rule(&mut self, cx: &mut Context<Self>) -> bool {
        let host = self.bp_host_input.read(cx).value().trim().to_string();
        let path = self.bp_path_input.read(cx).value().trim().to_string();
        if host.is_empty() && path.is_empty() {
            self.status_banner = crate::i18n::t("请至少填写断点 Host 或 Path").into();
            return false;
        }
        let phase_tag = if self.new_bp_response { "Resp" } else { "Req" };
        let name = crate::i18n::t3("{0} 断点 {1}{2}", &(phase_tag), &(host), &(path));
        self.config.breakpoint_rules.insert(
            0,
            BreakpointRule {
                id: Uuid::new_v4().to_string(),
                name,
                enabled: true,
                host_contains: host,
                path_contains: path,
                break_request: !self.new_bp_response,
                break_response: self.new_bp_response,
            },
        );
        self.bp_host_input.update(cx, |tf, cx| tf.clear(cx));
        self.bp_path_input.update(cx, |tf, cx| tf.clear(cx));
        self.status_banner = crate::i18n::t("已添加断点规则").into();
        self.recompile();
        true
    }

    pub fn toggle_breakpoint_rule(&mut self, id: &str) {
        if let Some(r) = self.config.breakpoint_rules.iter_mut().find(|r| r.id == id) {
            r.enabled = !r.enabled;
        }
        self.recompile();
    }

    pub fn delete_breakpoint_rule(&mut self, id: &str) {
        self.config.breakpoint_rules.retain(|r| r.id != id);
        self.recompile();
    }

    pub fn replay_selected_capture(&mut self) {
        let entries = self.captured_entries();
        let selected = self
            .selected_capture_id
            .and_then(|id| entries.iter().find(|e| e.id == id).cloned())
            .or_else(|| entries.first().cloned());
        let Some(ex) = selected else {
            self.status_banner = crate::i18n::t("没有可重放的抓包记录").into();
            return;
        };
        if self.mitm_handle.is_none() {
            self.toggle_mitm();
            if self.mitm_handle.is_none() {
                return;
            }
        }
        let addr = SocketAddr::from(([127, 0, 0, 1], self.config.mitm.listen_port));
        self.tokio_rt.spawn(async move {
            let _ = replay_exchange(addr, &ex).await;
        });
        self.status_banner = crate::i18n::t("已重放选中请求").into();
    }

    pub fn copy_selected_curl(&mut self, cx: &mut Context<Self>) {
        let entries = self.captured_entries();
        let selected = self
            .selected_capture_id
            .and_then(|id| entries.iter().find(|e| e.id == id).cloned())
            .or_else(|| entries.first().cloned());
        let Some(ex) = selected else {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("没有可导出的抓包记录"));
            return;
        };
        let curl = format_curl(&ex);
        cx.write_to_clipboard(ClipboardItem::new_string(curl));
        self.push_toast(ToastLevel::Success, crate::i18n::t("已复制 cURL 命令到剪贴板"));
    }

    pub fn copy_selected_fetch(&mut self, cx: &mut Context<Self>) {
        let entries = self.captured_entries();
        let selected = self
            .selected_capture_id
            .and_then(|id| entries.iter().find(|e| e.id == id).cloned())
            .or_else(|| entries.first().cloned());
        let Some(ex) = selected else {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("没有可导出的抓包记录"));
            return;
        };
        self.copy_fetch_for_exchange(&ex, cx);
    }

    pub fn copy_fetch_for_exchange(&mut self, ex: &CapturedExchange, cx: &mut Context<Self>) {
        let url = format!("{}://{}{}", ex.scheme, ex.host, ex.path);
        let mut hdr_map = serde_json::Map::new();
        for (k, v) in &ex.req_headers {
            let kl = k.to_ascii_lowercase();
            if matches!(kl.as_str(), "host" | "content-length" | "connection" | "accept-encoding") {
                continue;
            }
            hdr_map.insert(k.clone(), serde_json::Value::String(v.clone()));
        }
        let mut opts = serde_json::Map::new();
        opts.insert("method".into(), serde_json::Value::String(ex.method.clone()));
        opts.insert("headers".into(), serde_json::Value::Object(hdr_map));
        if !ex.req_body_preview.trim().is_empty()
            && !matches!(ex.method.as_str(), "GET" | "HEAD")
        {
            opts.insert(
                "body".into(),
                serde_json::Value::String(ex.req_body_preview.clone()),
            );
        }
        let code = format!(
            "fetch({}, {});",
            serde_json::to_string(&url).unwrap_or_else(|_| "\"\"".into()),
            serde_json::to_string_pretty(&serde_json::Value::Object(opts))
                .unwrap_or_else(|_| "{}".into())
        );
        cx.write_to_clipboard(ClipboardItem::new_string(code));
        self.context_menu = None;
        self.push_toast(ToastLevel::Success, crate::i18n::t("已复制 JS Fetch 代码"));
    }

    pub fn copy_selected_python(&mut self, cx: &mut Context<Self>) {
        let entries = self.captured_entries();
        let selected = self
            .selected_capture_id
            .and_then(|id| entries.iter().find(|e| e.id == id).cloned())
            .or_else(|| entries.first().cloned());
        let Some(ex) = selected else {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("没有可导出的抓包记录"));
            return;
        };
        self.copy_python_for_exchange(&ex, cx);
    }

    pub fn copy_python_for_exchange(&mut self, ex: &CapturedExchange, cx: &mut Context<Self>) {
        let url = format!("{}://{}{}", ex.scheme, ex.host, ex.path);
        let mut hdr_lines = Vec::new();
        for (k, v) in &ex.req_headers {
            let kl = k.to_ascii_lowercase();
            if matches!(kl.as_str(), "host" | "content-length" | "connection" | "accept-encoding") {
                continue;
            }
            hdr_lines.push(format!(
                "    {}: {},",
                serde_json::to_string(k).unwrap_or_default(),
                serde_json::to_string(v).unwrap_or_default()
            ));
        }
        let method = ex.method.to_ascii_lowercase();
        let mut code = String::from("import requests\n\n");
        code.push_str(&format!(
            "url = {}\n",
            serde_json::to_string(&url).unwrap_or_default()
        ));
        if hdr_lines.is_empty() {
            code.push_str("headers = {}\n");
        } else {
            code.push_str("headers = {\n");
            for line in hdr_lines {
                code.push_str(&line);
                code.push('\n');
            }
            code.push_str("}\n");
        }
        if !ex.req_body_preview.trim().is_empty()
            && !matches!(ex.method.as_str(), "GET" | "HEAD")
        {
            code.push_str(&format!(
                "data = {}\nresp = requests.{}(url, headers=headers, data=data)\n",
                serde_json::to_string(&ex.req_body_preview).unwrap_or_default(),
                method
            ));
        } else {
            code.push_str(&format!(
                "resp = requests.{}(url, headers=headers)\n",
                method
            ));
        }
        code.push_str("print(resp.status_code, resp.text)\n");
        cx.write_to_clipboard(ClipboardItem::new_string(code));
        self.context_menu = None;
        self.push_toast(ToastLevel::Success, crate::i18n::t("已复制 Python requests 代码"));
    }

    pub fn step_capture_selection(&mut self, delta: isize) {
        match self.capture_sub_tab {
            CaptureSubTab::Packets => {
                let ids: Vec<u64> = self
                    .packet_entries()
                    .into_iter()
                    .map(|p| p.id)
                    .collect();
                if ids.is_empty() {
                    return;
                }
                let cur = self
                    .selected_packet_id
                    .and_then(|id| ids.iter().position(|x| *x == id))
                    .unwrap_or(0) as isize;
                let next = (cur + delta).clamp(0, ids.len() as isize - 1) as usize;
                self.selected_packet_id = Some(ids[next]);
            }
            CaptureSubTab::Flows => {
                let pfilter = self.capture_proto_filter;
                let tree_host = self.capture_tree_host.clone();
                let mut entries: Vec<_> = self
                    .captured_entries()
                    .into_iter()
                    .filter(|e| {
                        tree_host
                            .as_deref()
                            .map(|h| e.host == h)
                            .unwrap_or(true)
                    })
                    .filter(|e| match pfilter {
                        CaptureProtocolFilter::All => true,
                        CaptureProtocolFilter::Http => matches!(
                            e.protocol,
                            CaptureProtocol::Http | CaptureProtocol::Https | CaptureProtocol::Http2
                        ),
                        CaptureProtocolFilter::WebSocket => {
                            e.protocol == CaptureProtocol::WebSocket
                        }
                        CaptureProtocolFilter::Tcp => e.protocol == CaptureProtocol::Tcp,
                        CaptureProtocolFilter::Udp => e.protocol == CaptureProtocol::Udp,
                        CaptureProtocolFilter::Dns => e.protocol == CaptureProtocol::Dns,
                    })
                    .collect();
                let sort_col = self.capture_sort_col;
                let sort_asc = self.capture_sort_asc;
                entries.sort_by(|a, b| {
                    let ord = match sort_col {
                        CaptureSortColumn::Id => a.id.cmp(&b.id),
                        CaptureSortColumn::Method => a.method.cmp(&b.method),
                        CaptureSortColumn::Status => a.status.cmp(&b.status),
                        CaptureSortColumn::Host => {
                            a.host.cmp(&b.host).then_with(|| a.path.cmp(&b.path))
                        }
                        CaptureSortColumn::Process => a
                            .process_name
                            .as_deref()
                            .unwrap_or("")
                            .cmp(b.process_name.as_deref().unwrap_or("")),
                        CaptureSortColumn::Size => (a.req_body_len + a.resp_body_len)
                            .cmp(&(b.req_body_len + b.resp_body_len)),
                        CaptureSortColumn::Duration => a.duration_ms.cmp(&b.duration_ms),
                    };
                    if sort_asc { ord } else { ord.reverse() }
                });
                let ids: Vec<u64> = entries.into_iter().map(|e| e.id).collect();
                if ids.is_empty() {
                    return;
                }
                let cur = self
                    .selected_capture_id
                    .and_then(|id| ids.iter().position(|x| *x == id))
                    .unwrap_or(0) as isize;
                let next = (cur + delta).clamp(0, ids.len() as isize - 1) as usize;
                self.selected_capture_id = Some(ids[next]);
            }
            _ => {}
        }
    }

    // ---- Policy Groups & Nodes ----

    pub fn select_group_member(&mut self, group_id: &str, member: &str) {
        let mut group_tag = None;
        if let Some(group) = self.config.policy_groups.iter_mut().find(|g| g.id == group_id) {
            group.selected = member.to_string();
            group_tag = Some(group.tag.clone());
        }
        if let Some(ref tag) = group_tag {
            self.live_group_now.insert(tag.clone(), member.to_string());
            self.push_toast(
                ToastLevel::Success,
                crate::i18n::t2("策略组 [{0}] 已切换为 {1}", &(tag), &(member)),
            );
        }
        self.exit_ip_info = None;
        self.full_exit_report = None;
        if self.config.proxy_enabled {
            let flush_conns = self.config.auto_close_connections_on_switch;
            if let Some(tag) = group_tag {
                let m = member.to_string();
                let addr = self.clash_controller_addr();
                let log_hub = Arc::clone(&self.log_hub);
                self.tokio_rt.spawn(async move {
                    match select_proxy_group_member(&addr, &tag, &m).await {
                        Ok(()) => {
                            if flush_conns {
                                let _ = close_connection(&addr, None).await;
                            }
                        }
                        Err(err) => {
                            log_hub.push(
                                "System",
                                LogLevel::Warn,
                                crate::i18n::t3("Clash API 切换策略组 [{0} -> {1}] 失败: {2}", &(tag), &(m), &(err)),
                            );
                        }
                    }
                });
            }
            self.pending_exit_recheck_at = Some(Instant::now() + Duration::from_millis(380));
            // Zero-drop config sync without restarting sing-box; old connections flushed via Clash API.
            self.recompile_inner(false);
        } else {
            self.recompile();
        }
    }

    pub fn set_default_outbound(&mut self, tag: &str) {
        let is_group = self.config.policy_groups.iter().any(|g| g.tag == tag);
        let is_special = matches!(tag, "DIRECT" | "BLOCK");
        if !is_group && !is_special {
            if let Some(proxy_gid) = self
                .config
                .policy_groups
                .iter_mut()
                .find(|g| g.tag == "Proxy")
                .map(|g| {
                    if !g.members.iter().any(|m| m == tag) {
                        g.members.push(tag.to_string());
                    }
                    g.id.clone()
                })
            {
                self.config.default_outbound = "Proxy".into();
                self.select_group_member(&proxy_gid, tag);
                return;
            }
        }
        self.config.default_outbound = tag.to_string();
        self.exit_ip_info = None;
        self.full_exit_report = None;
        self.push_toast(ToastLevel::Success, crate::i18n::t1("默认出站已设为: {0}", &(tag)));
        self.recompile();
        if self.config.proxy_enabled && self.config.auto_close_connections_on_switch {
            let addr = self.clash_controller_addr();
            self.tokio_rt.spawn(async move {
                let _ = close_connection(&addr, None).await;
            });
            self.pending_exit_recheck_at = Some(Instant::now() + Duration::from_millis(400));
        }
    }

    pub fn delete_node(&mut self, node_id: &str) {
        let Some(removed_tag) = self.config.nodes.iter().find(|n| n.id == node_id).map(|n| {
            if matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block) {
                None
            } else {
                Some(n.tag.clone())
            }
        }) else {
            return;
        };
        let Some(tag) = removed_tag else {
            self.status_banner = crate::i18n::t("内置 DIRECT / BLOCK 出口不可删除").into();
            return;
        };
        self.config.nodes.retain(|n| n.id != node_id);
        self.config.sanitize_references(None);
        self.status_banner = crate::i18n::t1("已删除节点 {0} 并同步清理引用", &(tag));
        self.recompile();
    }

    fn subscription_proxy_candidates(&self) -> Vec<String> {
        let mut cands = Vec::new();
        let own_mixed = format!("127.0.0.1:{}", self.config.mixed_port);
        let own_mitm = format!("127.0.0.1:{}", self.config.mitm.listen_port);
        if self.config.proxy_enabled
            && matches!(
                self.config.inbound_mode,
                InboundMode::SystemProxy | InboundMode::Mixed
            )
        {
            cands.push(format!("http://{}", own_mixed));
        }
        if let Some(sys_proxy) = detect_active_system_proxy() {
            let is_own_inactive_mixed = !self.config.proxy_enabled && sys_proxy.contains(&own_mixed);
            let is_own_inactive_mitm = self.mitm_handle.is_none() && sys_proxy.contains(&own_mitm);
            if !is_own_inactive_mixed
                && !is_own_inactive_mitm
                && !cands.iter().any(|c| c == &sys_proxy)
            {
                cands.push(sys_proxy);
            }
        }
        cands
    }

    pub fn refresh_subscription(&mut self, sub_id: &str) {
        self.refresh_subscription_inner(sub_id, false);
    }

    pub fn refresh_subscription_via_proxy(&mut self, sub_id: &str) {
        self.refresh_subscription_inner(sub_id, true);
    }

    fn refresh_subscription_inner(&mut self, sub_id: &str, proxy_only: bool) {
        let Some(sub) = self.config.subscriptions.iter().find(|s| s.id == sub_id).cloned() else {
            return;
        };
        if sub.is_local || (!sub.url.starts_with("http://") && !sub.url.starts_with("https://") && Path::new(&sub.url).exists()) {
            let path = sub.url.clone();
            let _ = self.import_subscription_from_path(Path::new(&path));
            if !self.fetching_sub {
                if let Some(next_id) = self.pending_sub_refresh_ids.pop_front() {
                    self.refresh_subscription_inner(&next_id, false);
                }
            }
            return;
        }
        if self.fetching_sub {
            self.status_banner = crate::i18n::t("正在拉取其他订阅，请稍候...").into();
            return;
        }
        let url_clone = sub.url.clone();
        let sub_name = sub.name.clone();
        let proxy_candidates = self.subscription_proxy_candidates();
        if proxy_only && proxy_candidates.is_empty() {
            let msg = crate::i18n::t("未检测到可用代理，请先开启代理核心或系统代理后再点「代理更新」").to_string();
            self.sub_last_feedback = Some((msg.clone(), true));
            self.status_banner = msg;
            return;
        }
        self.fetching_sub = true;
        let label = if proxy_only { crate::i18n::t("代理更新") } else { crate::i18n::t("更新订阅") };
        self.sub_last_feedback = Some((crate::i18n::t2("正在{0} {1} ...", &(label), &(sub_name)), false));
        self.status_banner = crate::i18n::t2("正在{0}: {1}...", &(label), &(sub_name));
        let slot = Arc::clone(&self.sub_fetch_result);
        self.tokio_rt.spawn(async move {
            let fetched = fetch_subscription_full(&url_clone, &proxy_candidates, proxy_only)
                .await
                .map_err(|e| e.to_string());
            if let Ok(mut guard) = slot.write() {
                *guard = Some((url_clone, fetched));
            }
        });
    }

    pub fn refresh_all_subscriptions(&mut self) {
        if self.config.subscriptions.is_empty() {
            self.status_banner = crate::i18n::t("当前没有可更新的订阅源").into();
            return;
        }
        let mut local_paths = Vec::new();
        let mut remote_ids = Vec::new();
        for s in &self.config.subscriptions {
            let is_local_src = s.is_local
                || (!s.url.starts_with("http://")
                    && !s.url.starts_with("https://")
                    && Path::new(&s.url).exists());
            if is_local_src {
                local_paths.push(s.url.clone());
            } else {
                remote_ids.push(s.id.clone());
            }
        }
        for path in local_paths {
            let _ = self.import_subscription_from_path(Path::new(&path));
        }
        if remote_ids.is_empty() {
            return;
        }
        if self.fetching_sub {
            for id in remote_ids {
                if !self.pending_sub_refresh_ids.contains(&id) {
                    self.pending_sub_refresh_ids.push_back(id);
                }
            }
            self.status_banner = crate::i18n::t("已将全部远程订阅加入更新队列").into();
            return;
        }
        let mut queue: std::collections::VecDeque<String> = remote_ids.into_iter().collect();
        if let Some(first) = queue.pop_front() {
            self.pending_sub_refresh_ids = queue;
            self.refresh_subscription_inner(&first, false);
        }
    }

    pub fn delete_subscription(&mut self, sub_id: &str) {
        let removed_tags: std::collections::HashSet<String> = self
            .config
            .nodes
            .iter()
            .filter(|n| n.source_id.as_deref() == Some(sub_id))
            .map(|n| n.tag.clone())
            .collect();
        self.config.subscriptions.retain(|s| s.id != sub_id);
        self.config
            .nodes
            .retain(|n| n.source_id.as_deref() != Some(sub_id));
        let before_rules = self.config.route_rules.len();
        self.config
            .route_rules
            .retain(|r| r.source_id.as_deref() != Some(sub_id));
        let removed_rules = before_rules.saturating_sub(self.config.route_rules.len());
        if self.node_sub_filter.as_deref() == Some(sub_id) {
            self.node_sub_filter = None;
        }
        self.rebuild_core_policy_groups();
        self.config.sanitize_references(None);
        self.status_banner = crate::i18n::t2("已移除订阅源并清理 {0} 个节点 / {1} 条规则", &(removed_tags.len()), &(removed_rules));
        self.recompile();
    }

    pub fn toggle_group_collapsed(&mut self, group_id: &str) {
        if !self.collapsed_groups.remove(group_id) {
            self.collapsed_groups.insert(group_id.to_string());
        }
    }

    pub fn auto_select_fastest_in_group(&mut self, group_id: &str) {
        let Some(grp) = self.config.policy_groups.iter().find(|g| g.id == group_id) else {
            return;
        };
        let best = grp
            .resolve_members(&self.config.nodes)
            .into_iter()
            .filter_map(|m| {
                let lat = self
                    .config
                    .nodes
                    .iter()
                    .find(|n| n.tag == m)
                    .and_then(|n| n.latency_ms)?;
                Some((m, lat))
            })
            .min_by_key(|(_, ms)| *ms);
        if let Some((tag, ms)) = best {
            self.select_group_member(group_id, &tag);
            self.status_banner = crate::i18n::t2("已自动切换至最快节点: {0} ({1} ms)", &(tag), &(ms));
        } else {
            self.status_banner = crate::i18n::t("当前策略组尚无测速结果，请先点击「测速」").into();
        }
    }

    pub fn run_latency_test(&mut self) {
        self.run_latency_test_for_tags(None);
    }

    pub fn test_single_node_latency(&mut self, node_id: &str) {
        if let Some(tag) = self
            .config
            .nodes
            .iter()
            .find(|n| n.id == node_id)
            .map(|n| n.tag.clone())
        {
            self.run_latency_test_for_tags(Some(vec![tag]));
        }
    }

    pub fn set_url_test_url(&mut self, url: &str) {
        let clean = url.trim().to_string();
        if clean.is_empty() {
            return;
        }
        self.config.url_test_url = clean.clone();
        for g in &mut self.config.policy_groups {
            if matches!(g.kind, PolicyGroupKind::UrlTest | PolicyGroupKind::Fallback) {
                g.test_url = clean.clone();
            }
        }
        self.status_banner = crate::i18n::t1("测速地址已设为: {0}", &(clean));
        self.recompile();
    }

    pub fn run_group_latency_test(&mut self, group_id: &str) {
        let tags: Option<Vec<String>> = self
            .config
            .policy_groups
            .iter()
            .find(|g| g.id == group_id)
            .map(|g| g.resolve_members(&self.config.nodes));
        self.run_latency_test_for_tags(tags);
    }

    fn run_latency_test_for_tags(&mut self, filter_tags: Option<Vec<String>>) {
        if self.testing_latency {
            return;
        }
        let use_unified = self.config.unified_delay;
        let egress_port = self.config.mitm.egress_socks_port;
        let controller_addr = self.clash_controller_addr();
        let test_url = self.config.url_test_url.clone();
        let allow_paused_sub = filter_tags.is_some();

        let mut targets: Vec<(String, String, ProxyProtocol)> = Vec::new();
        let mut target_nodes: Vec<ProxyNode> = Vec::new();
        let mut skipped = 0usize;
        for n in &self.config.nodes {
            let in_filter = filter_tags
                .as_ref()
                .map(|list| list.contains(&n.tag))
                .unwrap_or(true);
            if !in_filter {
                continue;
            }
            if !matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block) {
                let ok = if allow_paused_sub {
                    is_node_structurally_compilable(n)
                } else {
                    is_node_compilable(&self.config, n)
                };
                if !ok {
                    skipped += 1;
                    continue;
                }
                target_nodes.push(n.clone());
            }
            targets.push((n.id.clone(), n.tag.clone(), n.protocol));
        }
        if targets.is_empty() {
            self.testing_latency = false;
            self.status_banner = crate::i18n::t("没有可测速的节点").into();
            return;
        }

        let can_reuse_live = self.config.proxy_enabled
            && self.compiled_json == self.last_reloaded_json
            && target_nodes
                .iter()
                .all(|n| self.config.is_node_source_enabled(n));
        let singbox_bin = self.singbox_path.clone();
        let cfg_snap = self.config.clone();

        if !can_reuse_live && singbox_bin.is_none() {
            self.testing_latency = false;
            self.status_banner =
                crate::i18n::t("未检测到 sing-box 内核，无法执行真实端到端延迟测速").into();
            self.push_toast(ToastLevel::Error, self.status_banner.clone());
            return;
        }

        self.testing_latency = true;
        self.status_banner = if use_unified {
            crate::i18n::t("正在通过真实代理链路执行统一延迟 (Unified Delay) 测速...").into()
        } else {
            crate::i18n::t("正在通过 sing-box 核心并发执行真实 URL-Test 延迟测速...").into()
        };

        self.latency_test_ids = targets.iter().map(|(id, _, _)| id.clone()).collect();
        self.latency_skipped_count = skipped;
        self.latency_done
            .store(false, std::sync::atomic::Ordering::Relaxed);
        let results = Arc::clone(&self.latency_results);
        let done_flag = Arc::clone(&self.latency_done);

        self.tokio_rt.spawn(async move {
            let live_ready = can_reuse_live
                && tokio::time::timeout(
                    Duration::from_millis(400),
                    TcpStream::connect(("127.0.0.1", egress_port)),
                )
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false);

            let (active_socks_port, active_api_addr, ephemeral): (
                u16,
                String,
                Option<(tokio::process::Child, PathBuf)>,
            ) = if live_ready {
                (egress_port, controller_addr, None)
            } else {
                let Some(bin) = singbox_bin else {
                    done_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    return;
                };
                let free_socks = std::net::TcpListener::bind("127.0.0.1:0")
                    .and_then(|l| l.local_addr().map(|a| a.port()))
                    .ok();
                let free_api = std::net::TcpListener::bind("127.0.0.1:0")
                    .and_then(|l| l.local_addr().map(|a| a.port()))
                    .ok();
                let (Some(p_socks), Some(p_api)) = (free_socks, free_api) else {
                    done_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    return;
                };
                let probe_cfg = SingBoxCompiler::compile_latency_probe_config(
                    &cfg_snap,
                    &target_nodes,
                    p_socks,
                    p_api,
                );
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0);
                let tmp_path = std::env::temp_dir()
                    .join(format!("netprism-probe-{}-{}.json", std::process::id(), now_ms));
                let Ok(json_str) = serde_json::to_string(&probe_cfg) else {
                    done_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    return;
                };
                if std::fs::write(&tmp_path, json_str).is_err() {
                    done_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    return;
                }
                let mut cmd = tokio::process::Command::new(&bin);
                cmd.args(["run", "-c"])
                    .arg(&tmp_path)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null());
                #[cfg(target_os = "windows")]
                {
                    cmd.creation_flags(0x08000000);
                }
                let Ok(mut child) = cmd.spawn() else {
                    let _ = std::fs::remove_file(&tmp_path);
                    done_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    return;
                };
                let mut ready = false;
                for _ in 0..50 {
                    if let Ok(Some(_)) = child.try_wait() {
                        break;
                    }
                    if TcpStream::connect(("127.0.0.1", p_socks)).await.is_ok() {
                        ready = true;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                if !ready {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    let _ = std::fs::remove_file(&tmp_path);
                    done_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    return;
                }
                (p_socks, format!("127.0.0.1:{}", p_api), Some((child, tmp_path)))
            };

            let sem = Arc::new(tokio::sync::Semaphore::new(12));
            let mut handles = Vec::new();
            for (id, tag, proto) in targets {
                let res_ref = Arc::clone(&results);
                let sem_c = Arc::clone(&sem);
                let c_addr = active_api_addr.clone();
                let t_url = test_url.clone();
                handles.push(tokio::spawn(async move {
                    let _permit = sem_c.acquire().await;
                    let lat = match proto {
                        ProxyProtocol::Direct => Some(1),
                        ProxyProtocol::Block => None,
                        _ if use_unified && tag.len() <= 255 => {
                            match test_proxy_unified_delay(active_socks_port, &tag, &t_url, 4500)
                                .await
                            {
                                Ok(ms) => Some(ms),
                                Err(_) => {
                                    let fallback = "http://cp.cloudflare.com/generate_204";
                                    if t_url != fallback {
                                        test_proxy_unified_delay(
                                            active_socks_port,
                                            &tag,
                                            fallback,
                                            4500,
                                        )
                                        .await
                                        .ok()
                                    } else {
                                        None
                                    }
                                }
                            }
                        }
                        _ => match test_proxy_delay(&c_addr, &tag, &t_url, 4500).await {
                            Ok(ms) => Some(ms),
                            Err(_) => {
                                let fallback = "http://cp.cloudflare.com/generate_204";
                                if t_url != fallback {
                                    test_proxy_delay(&c_addr, &tag, fallback, 4500).await.ok()
                                } else {
                                    None
                                }
                            }
                        },
                    };
                    if let Ok(mut map) = res_ref.write() {
                        map.insert(id, lat);
                    }
                }));
            }
            for h in handles {
                let _ = h.await;
            }
            if let Some((mut child, tmp_path)) = ephemeral {
                let _ = child.kill().await;
                let _ = child.wait().await;
                let _ = std::fs::remove_file(&tmp_path);
            }
            done_flag.store(true, std::sync::atomic::Ordering::Relaxed);
        });
    }

    pub fn import_subscription_input(&mut self, cx: &mut Context<Self>) {
        self.sub_filter_include = self.sub_include_input.read(cx).value().trim().to_string();
        self.sub_filter_exclude = self.sub_exclude_input.read(cx).value().trim().to_string();
        let raw_orig = self.sub_url_input.read(cx).value().to_string();
        let raw = normalize_subscription_input(&raw_orig);
        if raw.is_empty() {
            self.sub_last_feedback = Some((
                crate::i18n::t("请先粘贴订阅链接（https://...）、Clash YAML、Surge [Proxy] 或节点链接").into(),
                true,
            ));
            self.status_banner = crate::i18n::t("请输入或粘贴订阅链接 / 节点内容").into();
            return;
        }

        if raw.starts_with("http://") || raw.starts_with("https://") {
            if self.fetching_sub {
                return;
            }
            let proxy_candidates = self.subscription_proxy_candidates();
            let route_hint = if proxy_candidates.is_empty() {
                crate::i18n::t("直连")
            } else {
                crate::i18n::t("直连 + 自动代理回退")
            };
            self.fetching_sub = true;
            self.sub_last_feedback = Some((crate::i18n::t1("正在拉取远程订阅（{0}）...", &(route_hint)), false));
            self.status_banner = crate::i18n::t1("正在拉取远程订阅（{0}）...", &(route_hint));
            self.log_hub.push(
                "System",
                LogLevel::Info,
                format!("开始拉取订阅: {} (代理候选: {:?})", raw, proxy_candidates),
            );
            let slot = Arc::clone(&self.sub_fetch_result);
            let url_clone = raw.clone();
            self.tokio_rt.spawn(async move {
                let fetched = fetch_subscription_full(&url_clone, &proxy_candidates, false)
                    .await
                    .map_err(|e| e.to_string());
                if let Ok(mut guard) = slot.write() {
                    *guard = Some((url_clone, fetched));
                }
            });
            return;
        }

        if let Some(local_path) = resolve_local_file_path(&raw) {
            if self.import_subscription_from_path(&local_path) {
                self.sub_url_input.update(cx, |tf, cx| tf.clear(cx));
            }
            return;
        }

        if self.merge_subscription_payload(&raw, None) {
            self.sub_url_input.update(cx, |tf, cx| tf.clear(cx));
        }
    }

    pub fn import_local_subscription_file(&mut self) {
        if let Some(path) = pick_text_file_native(crate::i18n::t("选择本地节点或订阅配置文件 (.yaml/.json/.conf/.txt/.sgmodule)")) {
            let _ = self.import_subscription_from_path(Path::new(&path));
        }
    }

    pub fn import_subscription_from_path(&mut self, path: &Path) -> bool {
        let lower_ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if lower_ext == "sgmodule" {
            return self.import_sgmodule_from_path(path);
        }
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let content = match std::fs::read_to_string(&canonical) {
            Ok(s) => s,
            Err(e) => {
                let msg = crate::i18n::t2("读取本地文件失败 ({0}): {1}", &(canonical.display()), &(e));
                self.sub_last_feedback = Some((msg.clone(), true));
                self.push_toast(ToastLevel::Error, msg.clone());
                self.status_banner = msg;
                return false;
            }
        };
        let file_name = canonical
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| crate::i18n::t("本地配置").into());
        let path_str = canonical.to_string_lossy().to_string();
        let meta = FetchedSubscription {
            body: String::new(),
            filename: Some(file_name),
            upload_bytes: None,
            download_bytes: None,
            total_bytes: None,
            expire_unix: None,
            update_interval_hours: None,
            home_url: None,
            provider_payloads: Vec::new(),
        };
        let ok = self.merge_subscription_payload_inner(&content, Some((path_str, meta)), true);
        if ok {
            self.push_toast(ToastLevel::Success, self.status_banner.clone());
        }
        ok
    }

    pub fn import_subscription_from_clipboard(&mut self, cx: &mut Context<Self>) {
        let Some(text) = cx.read_from_clipboard().and_then(|c| c.text()) else {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("剪贴板为空，请先复制订阅链接或节点内容"));
            return;
        };
        let trimmed = text.trim().to_string();
        if trimmed.is_empty() {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("剪贴板为空，请先复制订阅链接或节点内容"));
            return;
        }
        self.sub_url_input.update(cx, |tf, cx| tf.set_value(trimmed, cx));
        self.import_subscription_input(cx);
    }

    pub fn reveal_subscription_file(&mut self, sub_id: &str) {
        let Some(sub) = self.config.subscriptions.iter().find(|s| s.id == sub_id) else {
            return;
        };
        let target = sub
            .raw_file_path
            .as_deref()
            .filter(|p| Path::new(p).exists())
            .unwrap_or(&sub.url);
        if let Err(e) = reveal_in_file_manager(target) {
            self.push_toast(ToastLevel::Error, e);
        }
    }

    fn resolve_sub_raw_path(&self, sub: &SubscriptionSource) -> Option<String> {
        if let Some(ref p) = sub.raw_file_path {
            if !p.trim().is_empty() && Path::new(p).exists() {
                return Some(p.clone());
            }
        }
        if sub.is_local {
            if let Some(p) = resolve_local_file_path(&sub.url) {
                return Some(p.to_string_lossy().to_string());
            }
        }
        let fallback = self
            .data_dir
            .join("subscriptions")
            .join(format!("{}.yaml", sub.id));
        fallback.exists().then(|| fallback.to_string_lossy().to_string())
    }

    pub fn load_subscription_raw_preview(&mut self, sub_id: &str, cx: &mut Context<Self>) {
        self.sub_raw_editor_input.update(cx, |tf, cx| tf.clear(cx));
        self.sub_raw_truncated_notice = None;
        let Some(sub) = self.config.subscriptions.iter().find(|s| s.id == sub_id).cloned() else {
            self.sub_raw_file_path.clear();
            self.sub_raw_preview_text = crate::i18n::t("未找到该订阅记录").into();
            return;
        };
        if let Some(path) = self.resolve_sub_raw_path(&sub) {
            self.sub_raw_file_path = path.clone();
            match std::fs::read_to_string(&path) {
                Ok(content) => {
                    let max_bytes = 64 * 1024;
                    if content.len() > max_bytes {
                        let mut end = max_bytes;
                        while end > 0 && !content.is_char_boundary(end) {
                            end -= 1;
                        }
                        self.sub_raw_preview_text = content[..end].to_string();
                        self.sub_raw_truncated_notice = Some(crate::i18n::t1(
                            "文件较大（{0} KB），仅预览前 64 KB；建议使用外部编辑器打开后点「重载文件」",
                            &(content.len() / 1024),
                        ));
                    } else {
                        self.sub_raw_preview_text = content;
                    }
                }
                Err(e) => {
                    self.sub_raw_preview_text = crate::i18n::t1("读取文件失败: {0}", &(e));
                }
            }
        } else {
            self.sub_raw_file_path = self
                .data_dir
                .join("subscriptions")
                .join(format!("{}.yaml", sub.id))
                .to_string_lossy()
                .to_string();
            let node_lines: Vec<String> = self
                .config
                .nodes
                .iter()
                .filter(|n| n.source_id.as_deref() == Some(sub.id.as_str()))
                .map(|n| format!("# {} | {} | {}:{}", n.tag, n.protocol.short_label(), n.server, n.port))
                .collect();
            self.sub_raw_preview_text = format!(
                "# {}\n# {}\n{}",
                crate::i18n::t("尚未缓存该订阅的原始文件（点击「更新」后会自动保存到本地）"),
                sub.url,
                node_lines.join("\n")
            );
            self.sub_raw_truncated_notice = Some(
                crate::i18n::t("当前为旧版订阅摘要，点击「更新」或粘贴完整配置保存即可生成本地源码文件")
                    .into(),
            );
        }
    }

    pub fn open_subscription_in_editor(&mut self, sub_id: &str) {
        let Some(sub) = self.config.subscriptions.iter().find(|s| s.id == sub_id).cloned() else {
            return;
        };
        let Some(path) = self.resolve_sub_raw_path(&sub) else {
            self.push_toast(
                ToastLevel::Warn,
                crate::i18n::t("尚未缓存原始文件，请先点击「更新」或保存一份内容"),
            );
            return;
        };
        match open_in_default_editor(&path) {
            Ok(()) => {
                self.push_toast(
                    ToastLevel::Success,
                    crate::i18n::t("已在外部编辑器打开，修改保存后请回到此处点「重载文件」"),
                );
            }
            Err(e) => {
                self.push_toast(ToastLevel::Error, e);
            }
        }
    }

    pub fn reload_subscription_raw_file(&mut self, sub_id: &str, cx: &mut Context<Self>) -> bool {
        let Some(sub) = self.config.subscriptions.iter().find(|s| s.id == sub_id).cloned() else {
            return false;
        };
        let Some(path) = self.resolve_sub_raw_path(&sub) else {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("未找到本地缓存的订阅源码文件"));
            return false;
        };
        let content = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                self.push_toast(ToastLevel::Error, crate::i18n::t1("读取文件失败: {0}", &(e)));
                return false;
            }
        };
        let meta = FetchedSubscription {
            body: content.clone(),
            filename: Some(sub.name.clone()),
            upload_bytes: (sub.upload_bytes > 0).then_some(sub.upload_bytes),
            download_bytes: (sub.download_bytes > 0).then_some(sub.download_bytes),
            total_bytes: (sub.total_bytes > 0).then_some(sub.total_bytes),
            expire_unix: (sub.expire_unix > 0).then_some(sub.expire_unix),
            update_interval_hours: (sub.update_interval_hours > 0)
                .then_some(sub.update_interval_hours),
            home_url: sub.home_url.clone(),
            provider_payloads: Vec::new(),
        };
        let ok = self.merge_subscription_payload_inner(&content, Some((sub.url, meta)), sub.is_local);
        if ok {
            self.load_subscription_raw_preview(sub_id, cx);
        }
        ok
    }

    pub fn save_subscription_raw_file(&mut self, sub_id: &str, cx: &mut Context<Self>) -> bool {
        let Some(sub) = self.config.subscriptions.iter().find(|s| s.id == sub_id).cloned() else {
            return false;
        };
        let pasted = self.sub_raw_editor_input.read(cx).value().to_string();
        if pasted.trim().is_empty() {
            self.push_toast(
                ToastLevel::Warn,
                crate::i18n::t("请在底部粘贴完整配置内容后再保存，或使用外部编辑器修改并点「重载文件」"),
            );
            return false;
        }
        let target_path = if let Some(p) = self.resolve_sub_raw_path(&sub) {
            PathBuf::from(p)
        } else {
            let dir = self.data_dir.join("subscriptions");
            let _ = std::fs::create_dir_all(&dir);
            dir.join(format!("{}.yaml", sub.id))
        };
        if let Some(parent) = target_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Err(e) = std::fs::write(&target_path, &pasted) {
            self.push_toast(ToastLevel::Error, crate::i18n::t1("写入订阅文件失败: {0}", &(e)));
            return false;
        }
        let meta = FetchedSubscription {
            body: pasted.clone(),
            filename: Some(sub.name.clone()),
            upload_bytes: (sub.upload_bytes > 0).then_some(sub.upload_bytes),
            download_bytes: (sub.download_bytes > 0).then_some(sub.download_bytes),
            total_bytes: (sub.total_bytes > 0).then_some(sub.total_bytes),
            expire_unix: (sub.expire_unix > 0).then_some(sub.expire_unix),
            update_interval_hours: (sub.update_interval_hours > 0)
                .then_some(sub.update_interval_hours),
            home_url: sub.home_url.clone(),
            provider_payloads: Vec::new(),
        };
        let ok = self.merge_subscription_payload_inner(&pasted, Some((sub.url, meta)), sub.is_local);
        if ok {
            self.push_toast(
                ToastLevel::Success,
                crate::i18n::t("已保存订阅源码并重新解析节点"),
            );
        }
        ok
    }

    pub fn save_edited_subscription(&mut self, sub_id: &str, cx: &mut Context<Self>) -> bool {
        let name = self.sub_edit_name_input.read(cx).value().trim().to_string();
        let url = self.sub_edit_url_input.read(cx).value().trim().to_string();
        let interval = self
            .sub_edit_interval_input
            .read(cx)
            .value()
            .trim()
            .parse::<u64>()
            .unwrap_or(0)
            .min(720);
        if url.is_empty() {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("订阅链接或本地文件路径不能为空"));
            return false;
        }
        if let Some(sub) = self.config.subscriptions.iter_mut().find(|s| s.id == sub_id) {
            if !name.is_empty() {
                sub.name = name;
            }
            sub.url = url.clone();
            sub.update_interval_hours = interval;
            sub.is_local = !url.starts_with("http://")
                && !url.starts_with("https://")
                && resolve_local_file_path(&url).is_some();
        } else {
            return false;
        }
        self.status_banner = crate::i18n::t("订阅信息已更新").into();
        self.push_toast(ToastLevel::Success, crate::i18n::t("订阅信息已更新"));
        self.recompile();
        true
    }

    pub fn export_all_nodes_uri_to_clipboard(&mut self, cx: &mut Context<Self>) {
        let uris: Vec<String> = self
            .config
            .nodes
            .iter()
            .filter(|n| !matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block))
            .map(format_node_uri)
            .filter(|s| !s.trim().is_empty())
            .collect();
        if uris.is_empty() {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("当前没有可导出的节点"));
            return;
        }
        let count = uris.len();
        cx.write_to_clipboard(ClipboardItem::new_string(uris.join("\n")));
        let msg = crate::i18n::t1("已复制 {0} 个节点分享链接到剪贴板", &(count));
        self.status_banner = msg.clone();
        self.push_toast(ToastLevel::Success, msg);
    }

    pub fn import_local_sgmodule_file(&mut self) -> bool {
        if let Some(path) = pick_text_file_native(crate::i18n::t("选择本地 Surge 模块 (.sgmodule)")) {
            return self.import_sgmodule_from_path(Path::new(&path));
        }
        false
    }

    pub fn import_sgmodule_from_path(&mut self, path: &Path) -> bool {
        let content = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                let msg = crate::i18n::t2("读取模块文件失败 ({0}): {1}", &(path.display()), &(e));
                self.push_toast(ToastLevel::Error, msg.clone());
                self.status_banner = msg;
                return false;
            }
        };
        let module = parse_sgmodule(&content);
        let mname = module.name.clone();
        let rc = module.rules.len();
        let rwc = module.rewrite_rules.len();
        let hc = module.mitm_hostnames.len();
        self.config.modules.insert(0, module);
        self.log_hub.push(
            "System",
            LogLevel::Info,
            crate::i18n::tf(
                "导入本地 .sgmodule [{0}] (规则 {1} / 改写 {2} / Hostname {3})",
                &[&mname, &rc.to_string(), &rwc.to_string(), &hc.to_string()],
            ),
        );
        let msg = crate::i18n::t1("已导入本地 Surge 模块: {0}", &(mname));
        self.status_banner = msg.clone();
        self.push_toast(ToastLevel::Success, msg);
        self.recompile();
        true
    }

    pub fn handle_dropped_files(&mut self, paths: &[PathBuf]) {
        if paths.is_empty() {
            return;
        }
        let mut imported = 0usize;
        let mut imported_sg = 0usize;
        for path in paths {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ext == "sgmodule" {
                if self.import_sgmodule_from_path(path) {
                    imported_sg += 1;
                }
            } else if matches!(ext.as_str(), "yaml" | "yml" | "json" | "conf" | "txt" | "list")
                || path.is_file()
            {
                if self.import_subscription_from_path(path) {
                    imported += 1;
                }
            }
        }
        if imported > 0 {
            self.active_tab = ActiveTab::Nodes;
        } else if imported_sg > 0 {
            self.active_tab = ActiveTab::Modules;
        }
    }

    fn merge_subscription_payload(
        &mut self,
        payload: &str,
        source_meta: Option<(String, FetchedSubscription)>,
    ) -> bool {
        self.merge_subscription_payload_inner(payload, source_meta, false)
    }

    fn merge_subscription_payload_inner(
        &mut self,
        payload: &str,
        source_meta: Option<(String, FetchedSubscription)>,
        is_local: bool,
    ) -> bool {
        let mut parsed = parse_subscription_bundle(payload);
        if let Ok(ref mut bundle) = parsed {
            if let Some((_, ref meta)) = source_meta {
                for p_payload in &meta.provider_payloads {
                    if let Ok(pb) = parse_subscription_bundle(p_payload) {
                        for node in pb.nodes {
                            if !bundle
                                .nodes
                                .iter()
                                .any(|n| n.tag == node.tag && n.server == node.server && n.port == node.port)
                            {
                                bundle.nodes.push(node);
                            }
                        }
                    }
                }
                // Populate `use:` groups that had no explicit member list or include filter.
                let all_node_tags: Vec<String> =
                    bundle.nodes.iter().map(|n| n.tag.clone()).collect();
                for grp in &mut bundle.groups {
                    if grp.members.is_empty() && grp.include_filter.is_none() {
                        grp.members = all_node_tags.clone();
                        if let Some(first) = grp.members.first() {
                            grp.selected = first.clone();
                        }
                    }
                }
            }
        }
        match parsed {
            Ok(mut bundle) if !bundle.nodes.is_empty() => {
                let raw_count = bundle.nodes.len();
                let inc_opt = (!self.sub_filter_include.trim().is_empty())
                    .then_some(self.sub_filter_include.as_str());
                let exc_opt = (!self.sub_filter_exclude.trim().is_empty())
                    .then_some(self.sub_filter_exclude.as_str());
                if inc_opt.is_some() || exc_opt.is_some() {
                    let filtered = apply_subscription_pipeline(bundle.nodes.clone(), inc_opt, exc_opt, None, None);
                    if !filtered.is_empty() {
                        bundle.nodes = filtered;
                    } else {
                        self.push_toast(
                            ToastLevel::Warn,
                            crate::i18n::t1("过滤正则过于严格（{0} 节点全部被排除），已保留原始节点", &(raw_count)),
                        );
                    }
                }
                bundle.nodes.retain(|n| !is_info_dummy_node(&n.tag));
                if bundle.nodes.is_empty() {
                    self.sub_last_feedback = Some((
                        "订阅仅包含信息占位节点，已保留现有节点".into(),
                        true,
                    ));
                    self.status_banner = "订阅未返回有效代理节点，已保留现有节点".into();
                    return false;
                }
                let total_parsed = bundle.nodes.len();
                let sub_label = source_meta
                    .as_ref()
                    .and_then(|(_, m)| m.filename.as_deref())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("订阅")
                    .to_string();
                let source_id_opt = source_meta.as_ref().map(|(url, _)| {
                    self.config
                        .subscriptions
                        .iter()
                        .find(|s| s.url == *url)
                        .map(|s| s.id.clone())
                        .unwrap_or_else(|| Uuid::new_v4().to_string())
                });

                let mut old_latency: HashMap<String, Option<u32>> = HashMap::new();
                let mut old_intel: HashMap<String, (Option<String>, Option<String>, Option<String>)> = HashMap::new();
                let mut old_sub_tags: std::collections::HashSet<String> =
                    std::collections::HashSet::new();
                if let Some(ref sid) = source_id_opt {
                    for n in self
                        .config
                        .nodes
                        .iter()
                        .filter(|n| n.source_id.as_deref() == Some(sid.as_str()))
                    {
                        old_latency.insert(n.tag.clone(), n.latency_ms);
                        old_intel.insert(
                            n.tag.clone(),
                            (n.ip_type.clone(), n.isp_org.clone(), n.exit_country.clone()),
                        );
                        old_sub_tags.insert(n.tag.clone());
                    }
                    if !old_sub_tags.is_empty() {
                        self.config
                            .nodes
                            .retain(|n| n.source_id.as_deref() != Some(sid.as_str()));
                    }
                }

                let mut added = 0;
                for mut node in bundle.nodes {
                    if let Some(ref sid) = source_id_opt {
                        node.source_id = Some(sid.clone());
                    }
                    if let Some(lat) = old_latency.get(&node.tag).copied().flatten() {
                        node.latency_ms = Some(lat);
                    }
                    if let Some((it, isp, cc)) = old_intel.get(&node.tag) {
                        node.ip_type = it.clone();
                        node.isp_org = isp.clone();
                        node.exit_country = cc.clone();
                    }
                    if node.ip_type.is_none() || node.isp_org.is_none() {
                        let (it, isp) = infer_node_line_tags(&node.tag, &node.server);
                        if node.ip_type.is_none() {
                            node.ip_type = it;
                        }
                        if node.isp_org.is_none() {
                            node.isp_org = isp;
                        }
                    }
                    // Disambiguate cross-subscription node tag collisions instead of dropping nodes.
                    if self.config.nodes.iter().any(|n| n.tag == node.tag) {
                        let base = node.tag.clone();
                        let mut candidate = format!("{} [{}]", base, sub_label);
                        let mut idx = 2usize;
                        while self.config.nodes.iter().any(|n| n.tag == candidate) {
                            candidate = format!("{} [{} #{}]", base, sub_label, idx);
                            idx += 1;
                        }
                        node.tag = candidate;
                    }
                    self.config.nodes.push(node);
                    added += 1;
                }

                // Merge subscription-provided `hosts:` & `dns.fake-ip-filter` non-destructively
                // (essential for airports like FlowerCloud that map custom edge domains or filter Fake-IP).
                for h in bundle.hosts {
                    if !self
                        .config
                        .dns
                        .hosts
                        .iter()
                        .any(|ex| ex.domain.eq_ignore_ascii_case(&h.domain))
                    {
                        self.config.dns.hosts.push(h);
                    }
                }
                for flt in bundle.fake_ip_excludes {
                    if !self
                        .config
                        .dns
                        .fake_ip_exclude
                        .iter()
                        .any(|ex| ex.eq_ignore_ascii_case(&flt))
                    {
                        self.config.dns.fake_ip_exclude.push(flt);
                    }
                }

                // Pure-node subscription import: do NOT pollute user policy groups or built-in rules!
                let added_groups = 0usize;
                let added_rules = 0usize;
                self.rebuild_core_policy_groups();
                if let Some((url, meta)) = source_meta {
                    let sid = source_id_opt.unwrap_or_else(|| Uuid::new_v4().to_string());
                    let now_ts = chrono::Local::now().format("%H:%M:%S").to_string();
                    let now_unix = chrono::Utc::now().timestamp().max(0) as u64;
                    let display_name = meta
                        .filename
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| {
                            Url::parse(&url)
                                .ok()
                                .and_then(|u| u.host_str().map(str::to_string))
                        })
                        .unwrap_or_else(|| crate::i18n::t("远程订阅").into());
                    let cached_raw_path = if is_local && Path::new(&url).is_file() {
                        Some(url.clone())
                    } else {
                        let dir = self.data_dir.join("subscriptions");
                        let _ = std::fs::create_dir_all(&dir);
                        let dest = dir.join(format!("{}.yaml", sid));
                        std::fs::write(&dest, payload)
                            .ok()
                            .map(|_| dest.to_string_lossy().to_string())
                    };
                    if let Some(existing) =
                        self.config.subscriptions.iter_mut().find(|s| s.url == url)
                    {
                        existing.name = display_name;
                        existing.last_updated = now_ts;
                        existing.last_updated_unix = now_unix;
                        existing.node_count = total_parsed;
                        existing.is_local = is_local;
                        if cached_raw_path.is_some() {
                            existing.raw_file_path = cached_raw_path;
                        }
                        if let Some(u) = meta.upload_bytes {
                            existing.upload_bytes = u;
                        }
                        if let Some(d) = meta.download_bytes {
                            existing.download_bytes = d;
                        }
                        if let Some(t) = meta.total_bytes {
                            existing.total_bytes = t;
                        }
                        if let Some(e) = meta.expire_unix {
                            existing.expire_unix = e;
                        }
                        if let Some(iv) = meta.update_interval_hours {
                            existing.update_interval_hours = iv;
                        }
                        if meta.home_url.is_some() {
                            existing.home_url = meta.home_url;
                        }
                    } else {
                        self.config.subscriptions.push(SubscriptionSource {
                            id: sid,
                            name: display_name,
                            url,
                            last_updated: now_ts,
                            last_updated_unix: now_unix,
                            node_count: total_parsed,
                            upload_bytes: meta.upload_bytes.unwrap_or(0),
                            download_bytes: meta.download_bytes.unwrap_or(0),
                            total_bytes: meta.total_bytes.unwrap_or(0),
                            expire_unix: meta.expire_unix.unwrap_or(0),
                            update_interval_hours: meta.update_interval_hours.unwrap_or(0),
                            home_url: meta.home_url,
                            include_regex: None,
                            exclude_regex: None,
                            rename_from: None,
                            rename_to: None,
                            enabled: true,
                            is_local,
                            raw_file_path: cached_raw_path,
                        });
                    }
                }
                let grp_note = if added_groups > 0 {
                    crate::i18n::t1("，{0} 个策略组", &(added_groups))
                } else {
                    String::new()
                };
                let rule_note = if added_rules > 0 {
                    crate::i18n::t1("，{0} 条规则", &(added_rules))
                } else {
                    String::new()
                };
                let sync_note = if !old_sub_tags.is_empty() {
                    crate::i18n::t1("（已同步替换 {0} 个旧节点）", &(old_sub_tags.len()))
                } else if total_parsed > added {
                    crate::i18n::t1("（{0} 个重复已跳过）", &(total_parsed - added))
                } else {
                    String::new()
                };
                let msg = format!(
                    "订阅导入成功：{} 个节点{}{}{}",
                    added, sync_note, grp_note, rule_note
                );
                self.log_hub.push("System", LogLevel::Info, msg.clone());
                self.sub_last_feedback = Some((msg.clone(), false));
                self.status_banner = msg;
                self.recompile();
                true
            }
            Ok(_) => {
                let msg =
                    crate::i18n::t("未解析到有效节点（请检查链接是否为 Surge/Clash/sing-box/URI 格式）")
                        .to_string();
                self.sub_last_feedback = Some((msg.clone(), true));
                self.status_banner = msg;
                false
            }
            Err(err) => {
                let msg = crate::i18n::t1("订阅解析失败: {0}", &(err));
                self.log_hub.push("System", LogLevel::Error, msg.clone());
                self.sub_last_feedback = Some((msg.clone(), true));
                self.status_banner = msg;
                false
            }
        }
    }

    pub fn import_sample_subscription(&mut self) {
        let sample = r#"
[Proxy]
KR-Game-SS = ss, kr-game.example.net, 8388, encrypt-method=aes-256-gcm, password=demo-password, udp-relay=true
HK-Edge-HY2 = hysteria2, hk-edge.example.net, 8443, password=demo-password, sni=hk-edge.example.net
"#;
        self.merge_subscription_payload(sample, None);
    }

    // ---- Apps & Games Routing ----

    pub fn refresh_running_apps(&mut self) {
        self.running_apps = list_running_apps().into_iter().take(60).collect();
        let cache_dir = self.data_dir.join("icon-cache");
        for ra in self.running_apps.iter().take(36) {
            if !self.app_icon_cache.contains_key(&ra.app_bundle_or_dir) {
                if let Some(png) = extract_app_icon_png(&ra.app_bundle_or_dir, &cache_dir) {
                    self.app_icon_cache.insert(ra.app_bundle_or_dir.clone(), png);
                }
            }
        }
        self.status_banner = crate::i18n::t1("已刷新本机进程，发现 {0} 个应用", &(self.running_apps.len()));
    }

    pub fn bind_running_app_by_path(&mut self, app: &RunningApp) {
        let matcher = if app.app_bundle_or_dir.ends_with(".app") {
            AppMatcher::DirectoryPrefix(app.app_bundle_or_dir.clone())
        } else {
            AppMatcher::ProcessName(app.name.clone())
        };
        if self.config.app_rules.iter().any(|r| r.matcher == matcher) {
            self.status_banner = crate::i18n::t1("{0} 已在分流规则中", &(app.display_name));
            return;
        }
        let target = self
            .config
            .outbound_tags()
            .into_iter()
            .next()
            .unwrap_or_else(|| "DIRECT".into());
        let id = Uuid::new_v4().to_string();
        self.config.app_rules.push(AppRule {
            id: id.clone(),
            display_name: app.display_name.clone(),
            matcher,
            extra_matchers: Vec::new(),
            target_outbound: target,
            mitm_enabled: false,
            enabled: true,
        });
        self.selected_app_rule_id = Some(id);
        self.status_banner = crate::i18n::t1("已绑定应用分流: {0}", &(app.display_name));
        self.recompile();
    }

    pub fn attach_extra_matcher_to_selected(&mut self, cx: &mut Context<Self>) -> bool {
        let raw = self
            .app_extra_matcher_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        if raw.is_empty() {
            self.status_banner = crate::i18n::t("请输入要附加的子进程名或目录路径").into();
            return false;
        }
        let target_id = self
            .selected_app_rule_id
            .clone()
            .or_else(|| self.config.app_rules.first().map(|r| r.id.clone()));
        let Some(tid) = target_id else {
            self.status_banner = crate::i18n::t("请先创建一个应用分流卡片").into();
            return false;
        };
        let matcher = if raw.contains('/') || raw.contains('\\') {
            AppMatcher::DirectoryPrefix(raw.clone())
        } else {
            AppMatcher::ProcessName(raw.clone())
        };
        if let Some(rule) = self.config.app_rules.iter_mut().find(|r| r.id == tid) {
            if !rule.extra_matchers.contains(&matcher) {
                rule.extra_matchers.push(matcher);
                self.status_banner = crate::i18n::t2("已将 {0} 合并至 [{1}]", &(raw), &(rule.display_name));
            }
        }
        self.app_extra_matcher_input.update(cx, |tf, cx| tf.clear(cx));
        self.recompile();
        true
    }

    pub fn toggle_app_rule_enabled(&mut self, rule_id: &str) {
        if let Some(rule) = self.config.app_rules.iter_mut().find(|r| r.id == rule_id) {
            rule.enabled = !rule.enabled;
        }
        self.recompile();
    }

    pub fn toggle_rule_mitm(&mut self, rule_id: &str) {
        if let Some(rule) = self.config.app_rules.iter_mut().find(|r| r.id == rule_id) {
            rule.mitm_enabled = !rule.mitm_enabled;
            self.status_banner = crate::i18n::t2("{0} 抓包已{1}", &(rule.display_name), &(if rule.mitm_enabled { crate::i18n::t("开启") } else { crate::i18n::t("关闭") }));
        }
        self.recompile();
    }

    pub fn delete_app_rule(&mut self, rule_id: &str) {
        self.config.app_rules.retain(|r| r.id != rule_id);
        if self.selected_app_rule_id.as_deref() == Some(rule_id) {
            self.selected_app_rule_id = self.config.app_rules.first().map(|r| r.id.clone());
        }
        self.push_toast(ToastLevel::Info, crate::i18n::t("已移除应用规则"));
        self.recompile();
    }

    pub fn remove_extra_matcher(&mut self, rule_id: &str, idx: usize) {
        if let Some(rule) = self.config.app_rules.iter_mut().find(|r| r.id == rule_id) {
            if idx < rule.extra_matchers.len() {
                let removed = rule.extra_matchers.remove(idx);
                self.push_toast(
                    ToastLevel::Info,
                    crate::i18n::t1("已移除子进程匹配: {0}", &(removed.value())),
                );
                self.recompile();
            }
        }
    }

    pub fn bind_preset_app_suite(
        &mut self,
        name: &str,
        main_proc: &str,
        extras: &[&str],
        outbound: &str,
    ) {
        if let Some(existing) = self
            .config
            .app_rules
            .iter_mut()
            .find(|r| r.display_name.eq_ignore_ascii_case(name))
        {
            existing.enabled = true;
            existing.target_outbound = outbound.to_string();
            self.push_toast(ToastLevel::Info, crate::i18n::t1("已启用并更新应用套件: {0}", &(name)));
            self.recompile();
            return;
        }
        let target = if self
            .config
            .outbound_tags()
            .iter()
            .any(|t| t == outbound)
        {
            outbound.to_string()
        } else {
            self.config.default_outbound.clone()
        };
        let extra_matchers = extras
            .iter()
            .map(|p| AppMatcher::ProcessName((*p).to_string()))
            .collect();
        self.config.app_rules.insert(
            0,
            AppRule {
                id: format!("app-{}", &Uuid::new_v4().to_string()[..8]),
                display_name: name.to_string(),
                matcher: AppMatcher::ProcessName(main_proc.to_string()),
                extra_matchers,
                target_outbound: target.clone(),
                mitm_enabled: false,
                enabled: true,
            },
        );
        self.push_toast(
            ToastLevel::Success,
            crate::i18n::t2("已添加应用套件 [{0}] → {1}", &(name), &(target)),
        );
        self.recompile();
    }

    // ---- Domain / IP / Geo Rules & Surge Evaluator ----

    pub fn run_rule_test(&mut self, cx: &Context<Self>) {
        let q = self.rule_test_input.read(cx).value().trim().to_string();
        if q.is_empty() {
            self.rule_eval_result = None;
            return;
        }
        let res = evaluate_route(&self.config, &q);
        self.status_banner = crate::i18n::t3("测试 [{0}] → 命中 {1} ({2})", &(q), &(res.matched_kind), &(res.outbound));
        self.rule_eval_result = Some(res);
    }

    pub fn save_route_rule(
        &mut self,
        editing_id: Option<&str>,
        cx: &mut Context<Self>,
    ) -> bool {
        let pattern = self.rule_pattern_input.read(cx).value().trim().to_string();
        if pattern.is_empty() {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("请输入域名、IP 网段、端口号、进程名或规则集"));
            return false;
        }
        let note_raw = self.rule_note_input.read(cx).value().trim().to_string();
        let note = if note_raw.is_empty() {
            crate::i18n::t("用户自定义规则").into()
        } else {
            note_raw
        };
        if let Some(eid) = editing_id {
            if let Some(rr) = self.config.route_rules.iter_mut().find(|r| r.id == eid) {
                rr.kind = self.new_rule_kind;
                rr.pattern = pattern.clone();
                rr.target_outbound = self.new_rule_target.clone();
                rr.note = note;
                // Mark as user-owned so subscription refreshes preserve edits.
                rr.source_id = None;
            }
            self.push_toast(
                ToastLevel::Success,
                crate::i18n::t3("已更新规则: {0} {1} → {2}", &(self.new_rule_kind.badge()), &(pattern), &(self.new_rule_target)),
            );
        } else {
            let rule = RouteRule {
                id: Uuid::new_v4().to_string(),
                kind: self.new_rule_kind,
                pattern: pattern.clone(),
                target_outbound: self.new_rule_target.clone(),
                note,
                enabled: true,
                source_id: None,
            };
            self.config.route_rules.insert(0, rule);
            self.push_toast(
                ToastLevel::Success,
                crate::i18n::t3("已添加规则: {0} {1} → {2}", &(self.new_rule_kind.badge()), &(pattern), &(self.new_rule_target)),
            );
        }
        self.rule_pattern_input.update(cx, |tf, cx| tf.clear(cx));
        self.rule_note_input.update(cx, |tf, cx| tf.clear(cx));
        self.recompile();
        true
    }

    pub fn pin_route_rule_top(&mut self, id: &str) {
        if let Some(idx) = self.config.route_rules.iter().position(|r| r.id == id) {
            if idx > 0 {
                let item = self.config.route_rules.remove(idx);
                self.config.route_rules.insert(0, item);
                self.push_toast(ToastLevel::Info, crate::i18n::t("已置顶该分流规则"));
                self.recompile();
            }
        }
    }

    pub fn deduplicate_route_rules(&mut self) {
        let before = self.config.route_rules.len();
        let mut seen = std::collections::HashSet::new();
        self.config.route_rules.retain(|r| {
            let key = (r.kind.badge(), r.pattern.trim().to_ascii_lowercase());
            seen.insert(key)
        });
        let removed = before.saturating_sub(self.config.route_rules.len());
        if removed > 0 {
            self.push_toast(ToastLevel::Success, crate::i18n::t1("已清理 {0} 条重复规则", &(removed)));
            self.recompile();
        } else {
            self.push_toast(ToastLevel::Info, crate::i18n::t("当前没有重复规则"));
        }
    }

    pub fn add_preset_rule(&mut self, kind: RuleKind, pattern: &str, outbound: &str, note: &str) {
        let p_lower = pattern.trim().to_ascii_lowercase();
        if let Some(existing) = self
            .config
            .route_rules
            .iter_mut()
            .find(|r| r.kind == kind && r.pattern.trim().to_ascii_lowercase() == p_lower)
        {
            existing.enabled = true;
            existing.target_outbound = outbound.to_string();
            self.status_banner = crate::i18n::t3("已启用并更新内置规则: {0} {1} → {2}", &(kind.badge()), &(pattern), &(outbound));
        } else {
            self.config.route_rules.insert(
                0,
                RouteRule {
                    id: Uuid::new_v4().to_string(),
                    kind,
                    pattern: pattern.to_string(),
                    target_outbound: outbound.to_string(),
                    note: note.to_string(),
                    enabled: true,
                    source_id: None,
                },
            );
            self.status_banner = crate::i18n::t3("已添加常用规则: {0} {1} → {2}", &(kind.badge()), &(pattern), &(outbound));
        }
        self.recompile();
    }

    pub fn import_all_builtin_rules(&mut self) {
        let builtins = AppConfig::builtin_practical_rules();
        let mut added = 0;
        for br in builtins.into_iter().rev() {
            let exists = self.config.route_rules.iter().any(|r| {
                r.kind == br.kind
                    && r.pattern.trim().eq_ignore_ascii_case(br.pattern.trim())
            });
            if !exists {
                self.config.route_rules.insert(0, br);
                added += 1;
            }
        }
        self.status_banner = if added > 0 {
            crate::i18n::t1("已一键补齐 {0} 条内置常用规则（Google / YouTube / AI / GitHub / SSH 等）", &(added))
        } else {
            crate::i18n::t("所有内置常用规则均已存在").into()
        };
        self.recompile();
    }

    pub fn toggle_route_rule(&mut self, id: &str) {
        if let Some(rr) = self.config.route_rules.iter_mut().find(|r| r.id == id) {
            rr.enabled = !rr.enabled;
        }
        self.recompile();
    }

    pub fn move_route_rule(&mut self, id: &str, delta: isize) {
        if let Some(idx) = self.config.route_rules.iter().position(|r| r.id == id) {
            let next = idx as isize + delta;
            if next >= 0 && (next as usize) < self.config.route_rules.len() {
                self.config.route_rules.swap(idx, next as usize);
                self.recompile();
            }
        }
    }

    pub fn delete_route_rule(&mut self, id: &str) {
        self.config.route_rules.retain(|r| r.id != id);
        self.status_banner = crate::i18n::t("已删除分流规则").into();
        self.recompile();
    }

    // ---- DNS & Custom Hosts ----

    pub fn save_dns_fields(&mut self, cx: &Context<Self>) {
        let local = self.dns_local_input.read(cx).value().trim().to_string();
        let remote = self.dns_remote_input.read(cx).value().trim().to_string();
        let fallback = self.dns_fallback_input.read(cx).value().trim().to_string();
        let fakeip = self
            .dns_fakeip_range_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        if !fakeip.is_empty() {
            let valid_fakeip = fakeip
                .split_once('/')
                .map(|(ip_s, pfx_s)| {
                    ip_s.trim().parse::<std::net::Ipv4Addr>().is_ok()
                        && pfx_s
                            .trim()
                            .parse::<u8>()
                            .map(|p| (8..=30).contains(&p))
                            .unwrap_or(false)
                })
                .unwrap_or(false);
            if !valid_fakeip {
                self.push_toast(
                    ToastLevel::Error,
                    crate::i18n::t("Fake-IP 网段格式无效，例如 198.18.0.0/15"),
                );
                return;
            }
        }
        if !local.is_empty() {
            self.config.dns.local_dns = local;
        }
        if !remote.is_empty() {
            self.config.dns.remote_dns = remote;
        }
        if !fallback.is_empty() {
            self.config.dns.fallback_dns = fallback;
        }
        if !fakeip.is_empty() {
            self.config.dns.fake_ip_inet4_range = fakeip;
        }
        self.status_banner = crate::i18n::t("DNS 配置已保存并重新编译").into();
        self.recompile();
    }

    pub fn add_host_entry(&mut self, cx: &mut Context<Self>) {
        let domain = self.host_domain_input.read(cx).value().trim().to_string();
        let ip = self.host_ip_input.read(cx).value().trim().to_string();
        if domain.is_empty() || ip.is_empty() {
            self.status_banner = crate::i18n::t("请同时填写域名与目标 IP").into();
            return;
        }
        if ip.parse::<std::net::IpAddr>().is_err() {
            self.push_toast(
                ToastLevel::Error,
                crate::i18n::t("目标 IP 格式无效（请输入合法 IPv4 或 IPv6 地址）"),
            );
            return;
        }
        self.config.dns.hosts.push(HostEntry {
            id: Uuid::new_v4().to_string(),
            domain: domain.clone(),
            ip: ip.clone(),
            enabled: true,
        });
        self.host_domain_input.update(cx, |tf, cx| tf.clear(cx));
        self.host_ip_input.update(cx, |tf, cx| tf.clear(cx));
        self.status_banner = crate::i18n::t2("已添加 Host 映射: {0} → {1}", &(domain), &(ip));
        self.recompile();
    }

    pub fn toggle_host_entry(&mut self, id: &str) {
        if let Some(h) = self.config.dns.hosts.iter_mut().find(|h| h.id == id) {
            h.enabled = !h.enabled;
        }
        self.recompile();
    }

    pub fn delete_host_entry(&mut self, id: &str) {
        self.config.dns.hosts.retain(|h| h.id != id);
        self.recompile();
    }

    // ---- Rewrite ----

    pub fn save_proxy_node(
        &mut self,
        editing_id: Option<&str>,
        cx: &mut Context<Self>,
    ) -> bool {
        let tag = self.node_tag_input.read(cx).value().trim().to_string();
        let server = self.node_server_input.read(cx).value().trim().to_string();
        let port = self
            .node_port_input
            .read(cx)
            .value()
            .trim()
            .parse::<u16>()
            .unwrap_or(0);
        if tag.is_empty() || server.is_empty() || port == 0 {
            self.status_banner = crate::i18n::t("请填写节点名称、服务器地址与有效端口 (1-65535)").into();
            return false;
        }
        let secret = self.node_secret_input.read(cx).value().trim().to_string();
        let method = self.node_method_input.read(cx).value().trim().to_string();
        let sni_raw = self.node_sni_input.read(cx).value().trim().to_string();
        let ws_raw = self.node_ws_path_input.read(cx).value().trim().to_string();
        let detour_raw = self.node_detour_input.read(cx).value().trim().to_string();
        let reality_pk = self.node_reality_pk_input.read(cx).value().trim().to_string();
        let reality_sid = self.node_reality_sid_input.read(cx).value().trim().to_string();
        let ws_host = self.node_ws_host_input.read(cx).value().trim().to_string();
        let grpc_svc = self.node_grpc_svc_input.read(cx).value().trim().to_string();
        let alpn: Vec<String> = self
            .node_alpn_input
            .read(cx)
            .value()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let obfs = self.node_obfs_input.read(cx).value().trim().to_string();
        let obfs_pw = self.node_obfs_pw_input.read(cx).value().trim().to_string();
        let wg_addr = self.node_wg_addr_input.read(cx).value().trim().to_string();
        let wg_peer_pk = self.node_wg_peer_pk_input.read(cx).value().trim().to_string();
        let ssh_key = self.node_ssh_key_input.read(cx).value().trim().to_string();
        if let Some(eid) = editing_id {
            let mut renamed: Option<String> = None;
            if let Some(existing) = self.config.nodes.iter_mut().find(|n| n.id == eid) {
                let old_tag = existing.tag.clone();
                let mut node = existing.clone();
                node.tag = tag.clone();
                node.protocol = self.node_edit_proto;
                node.server = server;
                node.port = port;
                node.password_or_uuid = secret;
                node.method_or_flow = method;
                node.tls = self.node_edit_tls;
                node.sni = (!sni_raw.is_empty()).then_some(sni_raw);
                node.udp = self.node_edit_proto.supports_udp();
                node.skip_cert_verify = self.node_edit_skip_cert;
                node.detour = (!detour_raw.is_empty()).then_some(detour_raw);
                node.reality_public_key = (!reality_pk.is_empty()).then_some(reality_pk);
                node.reality_short_id = (!reality_sid.is_empty()).then_some(reality_sid);
                node.ws_host = (!ws_host.is_empty()).then_some(ws_host);
                node.grpc_service_name = (!grpc_svc.is_empty()).then_some(grpc_svc);
                node.alpn = alpn;
                node.obfs = (!obfs.is_empty()).then_some(obfs);
                node.obfs_password = (!obfs_pw.is_empty()).then_some(obfs_pw);
                node.wg_local_address = (!wg_addr.is_empty()).then_some(wg_addr);
                node.wg_peer_public_key = (!wg_peer_pk.is_empty()).then_some(wg_peer_pk);
                node.ssh_private_key = (!ssh_key.is_empty()).then_some(ssh_key);
                if node.grpc_service_name.is_some() {
                    node.network = Some("grpc".into());
                } else if !ws_raw.is_empty() {
                    node.ws_path = Some(ws_raw);
                    if node.network.is_none() || node.network.as_deref() == Some("grpc") {
                        node.network = Some("ws".into());
                    }
                } else if node.network.as_deref() == Some("ws") {
                    node.ws_path = None;
                    node.network = None;
                }
                *existing = node;
                if old_tag != tag {
                    renamed = Some(old_tag);
                }
            }
            if let Some(old_tag) = renamed {
                for g in &mut self.config.policy_groups {
                    for m in &mut g.members {
                        if *m == old_tag {
                            *m = tag.clone();
                        }
                    }
                    if g.selected == old_tag {
                        g.selected = tag.clone();
                    }
                }
                for n in &mut self.config.nodes {
                    if n.detour.as_deref() == Some(old_tag.as_str()) {
                        n.detour = Some(tag.clone());
                    }
                }
            }
            self.push_toast(ToastLevel::Success, crate::i18n::t1("已更新节点: {0}", &(tag)));
        } else {
            let network = if !grpc_svc.is_empty() {
                Some("grpc".into())
            } else if !ws_raw.is_empty() {
                Some("ws".into())
            } else {
                None
            };
            let (ip_type, isp_org) = infer_node_line_tags(&tag, &server);
            let node = ProxyNode {
                id: format!("node-{}", &Uuid::new_v4().to_string()[..8]),
                tag: tag.clone(),
                protocol: self.node_edit_proto,
                server,
                port,
                password_or_uuid: secret,
                method_or_flow: method,
                tls: self.node_edit_tls,
                sni: (!sni_raw.is_empty()).then_some(sni_raw),
                reality_public_key: (!reality_pk.is_empty()).then_some(reality_pk),
                reality_short_id: (!reality_sid.is_empty()).then_some(reality_sid),
                udp: self.node_edit_proto.supports_udp(),
                latency_ms: None,
                skip_cert_verify: self.node_edit_skip_cert,
                network,
                ws_path: (!ws_raw.is_empty()).then_some(ws_raw),
                ws_host: (!ws_host.is_empty()).then_some(ws_host),
                grpc_service_name: (!grpc_svc.is_empty()).then_some(grpc_svc),
                alpn,
                obfs: (!obfs.is_empty()).then_some(obfs),
                obfs_password: (!obfs_pw.is_empty()).then_some(obfs_pw),
                alter_id: 0,
                source_id: None,
                detour: (!detour_raw.is_empty()).then_some(detour_raw),
                wg_peer_public_key: (!wg_peer_pk.is_empty()).then_some(wg_peer_pk),
                wg_local_address: (!wg_addr.is_empty()).then_some(wg_addr),
                wg_mtu: (self.node_edit_proto == ProxyProtocol::WireGuard).then_some(1280),
                ssh_private_key: (!ssh_key.is_empty()).then_some(ssh_key),
                plugin: None,
                plugin_opts: None,
                client_fingerprint: None,
                ws_max_early_data: None,
                ws_early_data_header: None,
                udp_over_tcp: false,
                hy2_up_mbps: None,
                hy2_down_mbps: None,
                tuic_congestion: None,
                ip_type,
                isp_org,
                exit_country: None,
            };
            if let Some(g) = self.config.policy_groups.iter_mut().find(|g| g.tag == "Proxy") {
                if !g.members.contains(&tag) {
                    g.members.push(tag.clone());
                }
            }
            self.config.nodes.push(node);
            self.push_toast(ToastLevel::Success, crate::i18n::t1("已添加手动节点: {0}", &(tag)));
        }
        self.recompile();
        true
    }

    pub fn parse_node_from_clipboard(&mut self, cx: &mut Context<Self>) {
        let Some(text) = cx.read_from_clipboard().and_then(|c| c.text()) else {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("剪贴板为空"));
            return;
        };
        let Ok(bundle) = parse_subscription_bundle(&text) else {
            self.push_toast(ToastLevel::Error, crate::i18n::t("剪贴板中未识别到有效节点 URI"));
            return;
        };
        let Some(n) = bundle
            .nodes
            .into_iter()
            .find(|n| !matches!(n.protocol, ProxyProtocol::Direct | ProxyProtocol::Block))
        else {
            self.push_toast(ToastLevel::Error, crate::i18n::t("剪贴板中未识别到有效节点 URI"));
            return;
        };
        self.node_edit_proto = n.protocol;
        self.node_edit_tls = n.tls;
        self.node_edit_skip_cert = n.skip_cert_verify;
        let tag = n.tag.clone();
        self.node_tag_input.update(cx, |tf, cx| tf.set_value(n.tag, cx));
        self.node_server_input.update(cx, |tf, cx| tf.set_value(n.server, cx));
        self.node_port_input.update(cx, |tf, cx| tf.set_value(n.port.to_string(), cx));
        self.node_secret_input.update(cx, |tf, cx| tf.set_value(n.password_or_uuid, cx));
        self.node_method_input.update(cx, |tf, cx| tf.set_value(n.method_or_flow, cx));
        self.node_sni_input.update(cx, |tf, cx| tf.set_value(n.sni.unwrap_or_default(), cx));
        self.node_ws_path_input.update(cx, |tf, cx| tf.set_value(n.ws_path.unwrap_or_default(), cx));
        self.node_detour_input.update(cx, |tf, cx| tf.set_value(n.detour.unwrap_or_default(), cx));
        self.node_reality_pk_input.update(cx, |tf, cx| tf.set_value(n.reality_public_key.unwrap_or_default(), cx));
        self.node_reality_sid_input.update(cx, |tf, cx| tf.set_value(n.reality_short_id.unwrap_or_default(), cx));
        self.node_ws_host_input.update(cx, |tf, cx| tf.set_value(n.ws_host.unwrap_or_default(), cx));
        self.node_grpc_svc_input.update(cx, |tf, cx| tf.set_value(n.grpc_service_name.unwrap_or_default(), cx));
        self.node_alpn_input.update(cx, |tf, cx| tf.set_value(n.alpn.join(", "), cx));
        self.node_obfs_input.update(cx, |tf, cx| tf.set_value(n.obfs.unwrap_or_default(), cx));
        self.node_obfs_pw_input.update(cx, |tf, cx| tf.set_value(n.obfs_password.unwrap_or_default(), cx));
        self.node_wg_addr_input.update(cx, |tf, cx| tf.set_value(n.wg_local_address.unwrap_or_default(), cx));
        self.node_wg_peer_pk_input.update(cx, |tf, cx| tf.set_value(n.wg_peer_public_key.unwrap_or_default(), cx));
        self.node_ssh_key_input.update(cx, |tf, cx| tf.set_value(n.ssh_private_key.unwrap_or_default(), cx));
        self.push_toast(ToastLevel::Success, crate::i18n::t1("已从剪贴板解析节点: {0}", &(tag)));
    }

    pub fn copy_node_uri(&mut self, node_id: &str, cx: &mut Context<Self>) {
        if let Some(n) = self.config.nodes.iter().find(|n| n.id == node_id) {
            let uri = format_node_uri(n);
            cx.write_to_clipboard(ClipboardItem::new_string(uri));
            self.status_banner = crate::i18n::t1("已复制节点分享链接: {0}", &(n.tag));
        }
    }

    pub fn save_policy_group(
        &mut self,
        editing_id: Option<&str>,
        cx: &mut Context<Self>,
    ) -> bool {
        let name = self.grp_name_input.read(cx).value().trim().to_string();
        if name.is_empty() {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("请输入策略组名称"));
            return false;
        }
        if editing_id.is_none() && self.config.policy_groups.iter().any(|g| g.tag == name) {
            self.push_toast(ToastLevel::Warn, crate::i18n::t1("策略组 [{0}] 已存在", &(name)));
            return false;
        }
        let inc_raw = self.grp_include_input.read(cx).value().trim().to_string();
        let exc_raw = self.grp_exclude_input.read(cx).value().trim().to_string();
        let interval_secs = self
            .grp_interval_input
            .read(cx)
            .value()
            .trim()
            .parse::<u64>()
            .unwrap_or(180)
            .clamp(30, 86400);
        let tolerance_ms = self
            .grp_tolerance_input
            .read(cx)
            .value()
            .trim()
            .parse::<u32>()
            .unwrap_or(50);
        let raw_members = self.grp_members_input.read(cx).value().trim().to_string();
        let members: Vec<String> = if raw_members.is_empty() {
            if !inc_raw.is_empty() {
                Vec::new()
            } else {
                let mut all: Vec<String> = self
                    .config
                    .nodes
                    .iter()
                    .filter(|n| n.protocol != ProxyProtocol::Block)
                    .map(|n| n.tag.clone())
                    .collect();
                if all.is_empty() {
                    all.push("DIRECT".into());
                }
                all
            }
        } else {
            raw_members
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        };

        if let Some(eid) = editing_id {
            if let Some(existing) = self.config.policy_groups.iter_mut().find(|g| g.id == eid) {
                let old_tag = existing.tag.clone();
                existing.tag = name.clone();
                existing.kind = self.grp_new_kind;
                existing.members = members;
                existing.include_filter = (!inc_raw.is_empty()).then_some(inc_raw);
                existing.exclude_filter = (!exc_raw.is_empty()).then_some(exc_raw);
                existing.interval_secs = interval_secs;
                existing.tolerance_ms = tolerance_ms;
                let resolved = existing.resolve_members(&self.config.nodes);
                if !resolved.contains(&existing.selected) {
                    existing.selected = resolved[0].clone();
                }
                if old_tag != name {
                    for g in &mut self.config.policy_groups {
                        for m in &mut g.members {
                            if *m == old_tag {
                                *m = name.clone();
                            }
                        }
                        if g.selected == old_tag {
                            g.selected = name.clone();
                        }
                    }
                    if self.config.default_outbound == old_tag {
                        self.config.default_outbound = name.clone();
                    }
                }
            }
            self.push_toast(ToastLevel::Success, crate::i18n::t1("已更新策略组: {0}", &(name)));
        } else {
            let mut grp = PolicyGroup {
                id: format!("grp-{}", &Uuid::new_v4().to_string()[..8]),
                tag: name.clone(),
                kind: self.grp_new_kind,
                members,
                selected: "DIRECT".into(),
                test_url: self.config.url_test_url.clone(),
                include_filter: (!inc_raw.is_empty()).then_some(inc_raw),
                exclude_filter: (!exc_raw.is_empty()).then_some(exc_raw),
                interval_secs,
                tolerance_ms,
            };
            let resolved = grp.resolve_members(&self.config.nodes);
            grp.selected = resolved[0].clone();
            self.config.policy_groups.push(grp);
            self.push_toast(ToastLevel::Success, crate::i18n::t1("已创建策略组: {0}", &(name)));
        }
        self.grp_name_input.update(cx, |tf, cx| tf.clear(cx));
        self.grp_members_input.update(cx, |tf, cx| tf.clear(cx));
        self.grp_include_input.update(cx, |tf, cx| tf.clear(cx));
        self.grp_exclude_input.update(cx, |tf, cx| tf.clear(cx));
        self.recompile();
        true
    }

    pub fn toggle_override_script(&mut self) {
        self.config.override_enabled = !self.config.override_enabled;
        let msg = if self.config.override_enabled {
            crate::i18n::t("已启用配置覆写脚本 (Profile JS Override)")
        } else {
            crate::i18n::t("已禁用配置覆写脚本")
        };
        self.push_toast(ToastLevel::Info, msg);
        self.recompile();
    }

    pub fn save_override_script(&mut self, cx: &Context<Self>) {
        self.config.override_script = self.override_script_input.read(cx).value().to_string();
        self.config.override_enabled = true;
        self.recompile();
        if self.override_last_error.is_none() {
            self.push_toast(ToastLevel::Success, crate::i18n::t("覆写脚本已应用并重新编译 sing-box 配置"));
        }
    }

    pub fn apply_override_template(&mut self, tpl_id: &str, cx: &mut Context<Self>) {
        let script = match tpl_id {
            "quic" => r#"function transform(config) { config.route.rules.unshift({ network: "udp", port: [443], action: "reject" }); return config; }"#,
            "debug" => r#"function transform(config) { config.log.level = "debug"; return config; }"#,
            _ => r#"function transform(config) { config.dns.rules.unshift({ domain_suffix: ["internal", "local"], server: "dns-local" }); return config; }"#,
        };
        self.override_script_input.update(cx, |tf, cx| tf.set_value(script, cx));
        self.config.override_script = script.to_string();
        self.config.override_enabled = true;
        self.recompile();
        if self.override_last_error.is_none() {
            self.push_toast(ToastLevel::Success, crate::i18n::t("已套用覆写模板并重新编译"));
        }
    }

    pub fn delete_policy_group(&mut self, group_id: &str) {
        let Some(tag) = self
            .config
            .policy_groups
            .iter()
            .find(|g| g.id == group_id)
            .map(|g| g.tag.clone())
        else {
            return;
        };
        if tag == "Proxy" {
            self.status_banner = crate::i18n::t("内置 Proxy 策略组不可删除").into();
            return;
        }
        self.config.policy_groups.retain(|g| g.id != group_id);
        for g in &mut self.config.policy_groups {
            g.members.retain(|m| m != &tag);
            if g.members.is_empty() {
                g.members.push("DIRECT".into());
            }
            if g.selected == tag {
                g.selected = g.members[0].clone();
            }
        }
        if self.config.default_outbound == tag {
            self.config.default_outbound = "Proxy".into();
        }
        self.status_banner = crate::i18n::t1("已删除策略组: {0}", &(tag));
        self.recompile();
    }

    pub fn open_edit_rewrite_modal(
        &mut self,
        rule_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(r) = self
            .config
            .rewrite_rules
            .iter()
            .find(|r| r.id == rule_id)
            .cloned()
        {
            self.rw_name_input.update(cx, |tf, cx| tf.set_value(r.name, cx));
            self.rw_host_input.update(cx, |tf, cx| tf.set_value(r.host_contains, cx));
            self.rw_path_input.update(cx, |tf, cx| tf.set_value(r.path_contains, cx));
            self.rw_body_input
                .update(cx, |tf, cx| tf.set_value(r.map_local_body.unwrap_or_default(), cx));
            self.rw_map_remote_input
                .update(cx, |tf, cx| tf.set_value(r.map_remote_url.unwrap_or_default(), cx));
            self.rw_replace_from_input
                .update(cx, |tf, cx| tf.set_value(r.body_replace_from.unwrap_or_default(), cx));
            self.rw_replace_to_input
                .update(cx, |tf, cx| tf.set_value(r.body_replace_to.unwrap_or_default(), cx));
            self.rw_del_hdr_input
                .update(cx, |tf, cx| tf.set_value(r.del_response_headers.join(", "), cx));
            self.rw_script_input
                .update(cx, |tf, cx| tf.set_value(r.script.unwrap_or_default(), cx));
            let req_h = r
                .add_request_headers
                .iter()
                .map(|(k, v)| format!("{}: {}", k, v))
                .collect::<Vec<_>>()
                .join("; ");
            let resp_h = r
                .add_response_headers
                .iter()
                .map(|(k, v)| format!("{}: {}", k, v))
                .collect::<Vec<_>>()
                .join("; ");
            self.rw_req_hdr_input.update(cx, |tf, cx| tf.set_value(req_h, cx));
            self.rw_resp_hdr_input.update(cx, |tf, cx| tf.set_value(resp_h, cx));
            self.rw_url_regex_input
                .update(cx, |tf, cx| tf.set_value(r.url_regex.unwrap_or_default(), cx));
            self.rw_url_redirect_input
                .update(cx, |tf, cx| tf.set_value(r.url_redirect.unwrap_or_default(), cx));
            self.rw_map_local_file_input
                .update(cx, |tf, cx| tf.set_value(r.map_local_file.unwrap_or_default(), cx));
            self.open_modal(ActiveModal::EditRewriteRule(Some(rule_id.to_string())), window, cx);
        }
    }

    pub fn quick_create_rewrite_from_flow(
        &mut self,
        ex: &CapturedExchange,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.rw_name_input
            .update(cx, |tf, cx| tf.set_value(crate::i18n::t1("改写 {0}", &(ex.path)), cx));
        self.rw_host_input
            .update(cx, |tf, cx| tf.set_value(ex.host.clone(), cx));
        self.rw_path_input
            .update(cx, |tf, cx| tf.set_value(ex.path.clone(), cx));
        self.rw_body_input
            .update(cx, |tf, cx| tf.set_value(ex.resp_body_preview.clone(), cx));
        self.rw_map_remote_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_replace_from_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_replace_to_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_del_hdr_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_script_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_req_hdr_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_resp_hdr_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_url_regex_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_url_redirect_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_map_local_file_input.update(cx, |tf, cx| tf.clear(cx));
        self.context_menu = None;
        self.active_tab = ActiveTab::Capture;
        self.capture_sub_tab = CaptureSubTab::Rewrites;
        self.open_modal(ActiveModal::EditRewriteRule(None), window, cx);
    }

    pub fn save_rewrite_rule(
        &mut self,
        editing_id: Option<&str>,
        cx: &mut Context<Self>,
    ) -> bool {
        let name = self.rw_name_input.read(cx).value().trim().to_string();
        let host = self.rw_host_input.read(cx).value().trim().to_string();
        let path = self.rw_path_input.read(cx).value().trim().to_string();
        let body = self.rw_body_input.read(cx).value().trim().to_string();
        let map_remote = self.rw_map_remote_input.read(cx).value().trim().to_string();
        let rep_from = self.rw_replace_from_input.read(cx).value().trim().to_string();
        let rep_to = self.rw_replace_to_input.read(cx).value().to_string();
        let del_hdrs: Vec<String> = self
            .rw_del_hdr_input
            .read(cx)
            .value()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let script = self.rw_script_input.read(cx).value().trim().to_string();
        let req_hdrs = parse_kv_pairs(&self.rw_req_hdr_input.read(cx).value());
        let resp_hdrs = parse_kv_pairs(&self.rw_resp_hdr_input.read(cx).value());
        let url_regex = self.rw_url_regex_input.read(cx).value().trim().to_string();
        let url_redirect = self.rw_url_redirect_input.read(cx).value().trim().to_string();
        let map_local_file = self.rw_map_local_file_input.read(cx).value().trim().to_string();

        if name.is_empty()
            && path.is_empty()
            && host.is_empty()
            && script.is_empty()
            && del_hdrs.is_empty()
            && req_hdrs.is_empty()
            && resp_hdrs.is_empty()
            && url_regex.is_empty()
            && map_local_file.is_empty()
        {
            self.status_banner = crate::i18n::t("请至少填写规则名称、匹配条件、Header、URL 正则、本地文件或脚本").into();
            return false;
        }

        let rule_name = if name.is_empty() {
            crate::i18n::t1("规则 {0}", &(if !path.is_empty() { &path } else { &host }))
        } else {
            name
        };

        let has_body = !body.is_empty();
        let is_map_local = has_body || !map_local_file.is_empty();
        let is_map_remote = !map_remote.is_empty();
        let is_body_replace = !rep_from.is_empty();
        let has_script = !script.is_empty();

        if let Some(eid) = editing_id {
            if let Some(existing) = self.config.rewrite_rules.iter_mut().find(|r| r.id == eid) {
                let mut updated = existing.clone();
                updated.name = rule_name.clone();
                updated.host_contains = host;
                updated.path_contains = path;
                updated.add_request_headers = req_hdrs;
                updated.add_response_headers = resp_hdrs;
                updated.del_response_headers = del_hdrs;
                updated.map_local_status = is_map_local.then(|| updated.map_local_status.unwrap_or(200));
                updated.map_local_body = has_body.then_some(body);
                updated.map_local_content_type = has_body.then(|| {
                    updated
                        .map_local_content_type
                        .unwrap_or_else(|| "application/json".into())
                });
                updated.map_local_file = (!map_local_file.is_empty()).then_some(map_local_file);
                updated.map_remote_url = is_map_remote.then_some(map_remote);
                updated.body_replace_from = is_body_replace.then_some(rep_from);
                updated.body_replace_to = is_body_replace.then_some(rep_to);
                updated.script = has_script.then_some(script);
                updated.url_regex = (!url_regex.is_empty()).then_some(url_regex);
                updated.url_redirect = (!url_redirect.is_empty()).then_some(url_redirect.clone());
                updated.url_redirect_status = (!url_redirect.is_empty()).then(|| updated.url_redirect_status.unwrap_or(302));
                *existing = updated;
            }
            self.status_banner = crate::i18n::t1("已更新改包规则: {0}", &(rule_name));
        } else {
            let new_rule = RewriteRule {
                id: Uuid::new_v4().to_string(),
                name: rule_name.clone(),
                enabled: true,
                host_contains: host,
                path_contains: path,
                add_request_headers: req_hdrs,
                del_request_headers: Vec::new(),
                add_response_headers: resp_hdrs,
                del_response_headers: del_hdrs,
                map_local_status: is_map_local.then_some(200),
                map_local_body: has_body.then_some(body),
                map_local_content_type: has_body.then_some("application/json".into()),
                map_local_file: (!map_local_file.is_empty()).then_some(map_local_file),
                map_remote_url: is_map_remote.then_some(map_remote),
                body_replace_from: is_body_replace.then_some(rep_from),
                body_replace_to: is_body_replace.then_some(rep_to),
                script: has_script.then_some(script),
                script_url: None,
                url_regex: (!url_regex.is_empty()).then_some(url_regex),
                url_redirect: (!url_redirect.is_empty()).then_some(url_redirect.clone()),
                url_redirect_status: (!url_redirect.is_empty()).then_some(302),
                reject: false,
            };
            self.config.rewrite_rules.insert(0, new_rule);
            self.status_banner = crate::i18n::t1("已添加改包规则: {0}", &(rule_name));
        }

        self.rw_name_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_host_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_path_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_body_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_map_remote_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_replace_from_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_replace_to_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_del_hdr_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_script_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_req_hdr_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_resp_hdr_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_url_regex_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_url_redirect_input.update(cx, |tf, cx| tf.clear(cx));
        self.rw_map_local_file_input.update(cx, |tf, cx| tf.clear(cx));
        self.recompile();
        true
    }

    pub fn save_ports_and_bypass(&mut self, cx: &Context<Self>) {
        let mixed = self.port_mixed_input.read(cx).value().trim().parse::<u16>().unwrap_or(0);
        let mitm = self.port_mitm_input.read(cx).value().trim().parse::<u16>().unwrap_or(0);
        let egress = self.port_egress_input.read(cx).value().trim().parse::<u16>().unwrap_or(0);
        let clash = self.port_clash_input.read(cx).value().trim().parse::<u16>().unwrap_or(0);
        let ports = [mixed, mitm, egress, clash];
        if ports.iter().any(|&p| p < 1024) {
            self.status_banner = crate::i18n::t("端口必须位于 1024–65535 之间").into();
            return;
        }
        let uniq: std::collections::HashSet<u16> = ports.into_iter().collect();
        if uniq.len() != 4 {
            self.status_banner = crate::i18n::t("Mixed / MITM / Egress / Clash API 端口不可重复").into();
            return;
        }
        let dns_port = self.config.mitm.dns_capture_port;
        let ponte_port = self.config.ponte_port;
        if ports.iter().any(|&p| p == dns_port || p == ponte_port) {
            self.push_toast(
                ToastLevel::Error,
                crate::i18n::t2("端口与 DNS 抓包(:{0})或 Ponte(:{1})冲突", &(dns_port), &(ponte_port)),
            );
            return;
        }
        let bypass: Vec<String> = self
            .sys_bypass_input
            .read(cx)
            .value()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let mitm_port_changed = self.config.mitm.listen_port != mitm;
        let egress_port_changed = self.config.mitm.egress_socks_port != egress;
        self.config.mixed_port = mixed;
        self.config.mitm.listen_port = mitm;
        self.config.mitm.egress_socks_port = egress;
        self.config.clash_api_port = clash;
        self.config.system_proxy_bypass = bypass.clone();

        if self.system_proxy_applied {
            sync_sys_proxy_lockfile(&self.data_dir, true, mixed);
            let slot = Arc::clone(&self.os_action_result);
            self.tokio_rt.spawn_blocking(move || {
                if let Ok(ok) = apply_system_proxy_with_bypass("127.0.0.1", mixed, true, &bypass) {
                    if let Ok(mut g) = slot.write() {
                        *g = Some((ok, false));
                    }
                }
            });
        }
        if (mitm_port_changed || egress_port_changed) && self.mitm_handle.is_some() {
            self.toggle_mitm();
            self.toggle_mitm();
        }
        self.status_banner = format!(
            "已保存端口 (Mixed :{} / MITM :{} / Egress :{} / API :{}) 与 {} 项绕过域名",
            mixed,
            mitm,
            egress,
            clash,
            self.config.system_proxy_bypass.len()
        );
        self.recompile();
    }

    pub fn toggle_launch_at_login(&mut self) {
        let next = !self.launch_at_login;
        match set_launch_at_login(next) {
            Ok(msg) => {
                self.launch_at_login = next;
                self.status_banner = msg;
            }
            Err(e) => {
                self.status_banner = crate::i18n::t1("开机自启设置失败: {0}", &(e));
            }
        }
    }

    pub fn run_exit_ip_check(&mut self) {
        if self.checking_exit_ip {
            return;
        }
        self.checking_exit_ip = true;
        let proxy_port = self.config.proxy_enabled.then_some(self.config.mixed_port);
        let slot = Arc::clone(&self.exit_ip_slot);
        self.status_banner = crate::i18n::t("正在并发检测直连与代理出口 IP...").into();
        self.tokio_rt.spawn(async move {
            let info = check_exit_ip(proxy_port).await;
            if let Ok(mut g) = slot.write() {
                *g = Some(info);
            }
        });
    }

    /// Follows `live_group_now` / policy groups from `start_tag` to find the actual leaf `ProxyNode`.
    pub fn resolve_active_leaf_node(&self, start_tag: &str) -> Option<&ProxyNode> {
        let mut cur = start_tag.to_string();
        let mut visited = std::collections::HashSet::new();
        for _ in 0..8 {
            if !visited.insert(cur.clone()) {
                return None;
            }
            if let Some(node) = self.config.nodes.iter().find(|n| n.tag == cur) {
                return if matches!(node.protocol, ProxyProtocol::Direct | ProxyProtocol::Block) {
                    None
                } else {
                    Some(node)
                };
            }
            if let Some(next) = self.live_group_now.get(&cur) {
                cur = next.clone();
                continue;
            }
            if let Some(grp) = self.config.policy_groups.iter().find(|g| g.tag == cur) {
                if !grp.selected.is_empty() && grp.selected != cur {
                    cur = grp.selected.clone();
                    continue;
                }
            }
            break;
        }
        None
    }

    pub fn run_full_exit_check(&mut self) {
        if self.full_exit_running {
            return;
        }
        self.full_exit_running = true;
        let proxy_running = self.config.proxy_enabled;
        let egress_port = self.config.mitm.egress_socks_port;
        let top_node = self
            .live_group_now
            .get("Proxy")
            .cloned()
            .or_else(|| {
                self.config
                    .policy_groups
                    .iter()
                    .find(|g| g.tag == "Proxy")
                    .map(|g| g.selected.clone())
            })
            .unwrap_or_else(|| self.config.default_outbound.clone());
        let leaf_node = self.resolve_active_leaf_node(&top_node);
        let active_node = leaf_node
            .map(|n| n.tag.clone())
            .unwrap_or_else(|| top_node.clone());
        let entry_target = leaf_node.map(|n| (n.server.clone(), n.port));
        let auth_user = if self.config.policy_groups.iter().any(|g| g.tag == "Proxy") {
            "Proxy".to_string()
        } else {
            self.config.default_outbound.clone()
        };
        let inbound_label = self.config.inbound_mode.label().to_string();
        let mode_label = crate::i18n::proxy_mode_label(self.config.mode).to_string();
        let slot = Arc::clone(&self.full_exit_slot);
        self.status_banner = crate::i18n::t("正在执行直连 / 入口 / 出口三段式全链路检测...").into();
        self.tokio_rt.spawn(async move {
            let rep = run_full_exit_report(
                proxy_running,
                egress_port,
                auth_user,
                active_node,
                entry_target,
                inbound_label,
                mode_label,
            )
            .await;
            if let Ok(mut g) = slot.write() {
                *g = Some(rep);
            }
        });
    }

    pub fn run_split_matrix_check(&mut self) {
        if self.split_matrix_running {
            return;
        }
        self.split_matrix_running = true;
        let mixed_port = self.config.proxy_enabled.then_some(self.config.mixed_port);
        let cfg_snap = self.config.clone();
        let slot = Arc::clone(&self.split_matrix_slot);
        self.status_banner = crate::i18n::t("正在并发验证国内/海外/AI 分流矩阵...").into();
        self.tokio_rt.spawn(async move {
            let res = run_split_route_matrix(mixed_port, cfg_snap).await;
            if let Ok(mut g) = slot.write() {
                *g = Some(res);
            }
        });
    }

    pub fn run_exit_speed_test(&mut self) {
        if self.speed_test_running {
            return;
        }
        self.speed_test_running = true;
        let socks_port = self
            .config
            .proxy_enabled
            .then_some(self.config.mitm.egress_socks_port);
        let auth_user = if self.config.policy_groups.iter().any(|g| g.tag == "Proxy") {
            "Proxy".to_string()
        } else {
            self.config.default_outbound.clone()
        };
        let node_tag = self
            .live_group_now
            .get("Proxy")
            .cloned()
            .or_else(|| {
                self.config
                    .policy_groups
                    .iter()
                    .find(|g| g.tag == "Proxy")
                    .map(|g| g.selected.clone())
            })
            .unwrap_or_else(|| self.config.default_outbound.clone());
        let slot = Arc::clone(&self.speed_test_slot);
        self.status_banner = crate::i18n::t1("正在对 [{0}] 执行 10MB 下载带宽测速...", &(node_tag));
        self.tokio_rt.spawn(async move {
            let res = run_proxy_speed_test(socks_port, auth_user, node_tag).await;
            if let Ok(mut g) = slot.write() {
                *g = Some(res);
            }
        });
    }

    pub fn run_full_exit_lab_suite(&mut self) {
        self.run_full_exit_check();
        self.run_split_matrix_check();
        self.run_unlock_probe();
    }

    pub fn export_profile_json(&mut self, cx: &mut Context<Self>) {
        let dir = self.data_dir.join("exports");
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join(format!(
            "netprism-profile-{}.json",
            chrono::Local::now().format("%Y%m%d-%H%M%S")
        ));
        match self.config.save_to_file(&file) {
            Ok(()) => {
                let p = file.display().to_string();
                cx.write_to_clipboard(ClipboardItem::new_string(p.clone()));
                self.status_banner = crate::i18n::t1("已导出 JSON 备份并复制路径: {0}", &(p));
            }
            Err(e) => self.status_banner = crate::i18n::t1("导出 JSON 失败: {0}", &(e)),
        }
    }

    pub fn export_profile_surge_conf(&mut self, cx: &mut Context<Self>) {
        let dir = self.data_dir.join("exports");
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join(format!(
            "netprism-{}.conf",
            chrono::Local::now().format("%Y%m%d-%H%M%S")
        ));
        let text = export_surge_conf(&self.config);
        match std::fs::write(&file, text) {
            Ok(()) => {
                let p = file.display().to_string();
                cx.write_to_clipboard(ClipboardItem::new_string(p.clone()));
                self.status_banner = crate::i18n::t1("已导出 Surge .conf 并复制路径: {0}", &(p));
            }
            Err(e) => self.status_banner = crate::i18n::t1("导出 Surge 配置失败: {0}", &(e)),
        }
    }

    pub fn import_profile_json(&mut self, cx: &mut Context<Self>) {
        let Some(path) = pick_text_file_native(crate::i18n::t("选择 NetPrism JSON 备份或 Surge .conf 文件")) else {
            return;
        };
        let Ok(raw) = std::fs::read_to_string(&path) else {
            self.status_banner = crate::i18n::t1("无法读取文件: {0}", &(path));
            return;
        };
        if let Ok(loaded) = serde_json::from_str::<AppConfig>(&raw) {
            let name = std::path::Path::new(&path)
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| crate::i18n::t("导入配置").into());
            if let Ok(entry) = self
                .profile_store
                .create_profile(&self.data_dir, &name, &loaded)
            {
                let was_proxy = self.config.proxy_enabled;
                self.config = loaded;
                self.config.proxy_enabled = was_proxy;
                self.sync_ui_theme();
                self.sync_config_inputs(cx);
                self.status_banner = crate::i18n::t1("已导入并切换至 Profile: {0}", &(entry.name));
                self.recompile();
            }
        } else {
            self.merge_subscription_payload(&raw, None);
        }
    }

    pub fn duplicate_active_profile(&mut self) {
        let name = crate::i18n::t1("{0} 副本", &(self.profile_store.active_name()));
        let seed = self.config.clone();
        if let Ok(entry) = self
            .profile_store
            .create_profile(&self.data_dir, &name, &seed)
        {
            self.status_banner = crate::i18n::t1("已复制并切换至: {0}", &(entry.name));
            self.recompile();
        }
    }

    pub fn filter_packets_by(&mut self, expr: String, cx: &mut Context<Self>) {
        self.wireshark_filter_input
            .update(cx, |tf, cx| tf.set_value(expr, cx));
        self.context_menu = None;
    }

    pub fn toggle_rewrite_rule(&mut self, rule_id: &str) {
        if let Some(rule) = self
            .config
            .rewrite_rules
            .iter_mut()
            .find(|r| r.id == rule_id)
        {
            rule.enabled = !rule.enabled;
            self.status_banner = crate::i18n::t2("改包规则 [{0}] 已{1}", &(rule.name), &(if rule.enabled { crate::i18n::t("启用") } else { crate::i18n::t("停用") }));
        }
        self.recompile();
    }

    pub fn delete_rewrite_rule(&mut self, rule_id: &str) {
        self.config.rewrite_rules.retain(|r| r.id != rule_id);
        self.status_banner = crate::i18n::t("已删除改包规则").into();
        self.recompile();
    }

    pub fn clear_captures(&mut self) {
        if let Ok(mut store) = self.capture_store.write() {
            store.clear();
        }
        self.selected_capture_id = None;
        self.last_capture_len = 0;
        self.last_mitm_bytes = 0;
        self.last_mirrored_capture_id = 0;
        self.status_banner = crate::i18n::t("已清空抓包缓冲区").into();
    }

    pub fn packet_entries(&self) -> Vec<PacketRecord> {
        self.packet_store
            .read()
            .map(|s| s.entries())
            .unwrap_or_default()
    }

    pub fn clear_packets(&mut self) {
        if let Ok(mut ps) = self.packet_store.write() {
            ps.clear();
        }
        self.selected_packet_id = None;
        self.status_banner = crate::i18n::t("已清空实时数据包列表").into();
    }

    pub fn toggle_wireshark_pause(&mut self) {
        self.wireshark_paused = !self.wireshark_paused;
        self.status_banner = if self.wireshark_paused {
            crate::i18n::t("实时抓包视图已暂停（后台缓冲区保留当前数据）").into()
        } else {
            crate::i18n::t("已恢复实时抓包").into()
        };
    }

    pub fn set_wireshark_quick_filter(&mut self, expr: &str, cx: &mut Context<Self>) {
        let val = expr.to_string();
        self.wireshark_filter_input
            .update(cx, |tf, cx| tf.set_value(val, cx));
    }

    pub fn export_packets_pcap(&mut self, cx: &mut Context<Self>) {
        let bytes = self
            .packet_store
            .read()
            .map(|s| s.export_pcap())
            .unwrap_or_default();
        if bytes.len() <= 24 {
            self.status_banner = crate::i18n::t("当前没有可导出的 .pcap 数据包").into();
            return;
        }
        let dir = self.data_dir.join("exports");
        let _ = std::fs::create_dir_all(&dir);
        let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
        let path = dir.join(format!("netprism-{}.pcap", ts));
        match std::fs::write(&path, &bytes) {
            Ok(()) => {
                let pstr = path.display().to_string();
                cx.write_to_clipboard(ClipboardItem::new_string(pstr.clone()));
                self.log_hub.push(
                    "System",
                    LogLevel::Info,
                    crate::i18n::t2("已导出 Wireshark .pcap 文件: {0} ({1} B)", &(pstr), &(bytes.len())),
                );
                self.status_banner = crate::i18n::t1("已导出 .pcap（可直接用 Wireshark 打开），路径已复制: {0}", &(pstr));
            }
            Err(e) => {
                self.status_banner = crate::i18n::t1("导出 .pcap 失败: {0}", &(e));
            }
        }
    }

    pub fn captured_entries(&self) -> Vec<CapturedExchange> {
        self.capture_store
            .read()
            .map(|s| s.entries())
            .unwrap_or_default()
    }

    pub fn ca_cert_preview(&self) -> String {
        if let Some(ca) = &self.ca {
            ca_install_command_preview(ca.cert_path())
        } else {
            crate::i18n::t("CA 证书尚未生成").into()
        }
    }

    pub fn copy_ca_command(&mut self, cx: &mut Context<Self>) {
        let cmd = self.ca_cert_preview();
        cx.write_to_clipboard(ClipboardItem::new_string(cmd));
        self.status_banner = crate::i18n::t("CA 证书信任命令已复制到剪贴板").into();
    }

    // ---- v1.1.0 Phase 1/2/3 Action Methods ----

    pub fn run_unlock_probe(&mut self) {
        if self.unlock_running {
            return;
        }
        self.unlock_running = true;
        let slot = Arc::clone(&self.unlock_slot);
        if self.config.proxy_enabled {
            let egress_port = self.config.mitm.egress_socks_port;
            let auth_user = if self.config.policy_groups.iter().any(|g| g.tag == "Proxy") {
                "Proxy".to_string()
            } else {
                self.config.default_outbound.clone()
            };
            let target_label = self
                .resolve_active_leaf_node(&auth_user)
                .map(|n| n.tag.clone())
                .unwrap_or_else(|| auth_user.clone());
            self.status_banner = crate::i18n::t1(
                "正在经 [{0}] 并发检测 8 项 AI 与流媒体解锁...",
                &(target_label),
            );
            self.tokio_rt.spawn(async move {
                let report =
                    probe_service_unlocks_via_socks5(egress_port, &auth_user, Some(target_label))
                        .await;
                if let Ok(mut g) = slot.write() {
                    *g = Some(report);
                }
            });
        } else {
            self.status_banner = crate::i18n::t("正在直连并发检测 8 项 AI 与流媒体解锁...").into();
            self.tokio_rt.spawn(async move {
                let report = probe_service_unlocks(None).await;
                if let Ok(mut g) = slot.write() {
                    *g = Some(report);
                }
            });
        }
    }

    pub fn run_unlock_probe_for_node(&mut self, node_tag: String) {
        if !self.config.proxy_enabled {
            self.push_toast(
                ToastLevel::Warn,
                crate::i18n::t("请先启动代理核心再检测单节点解锁"),
            );
            return;
        }
        if self.unlock_running {
            return;
        }
        self.unlock_running = true;
        self.context_menu = None;
        self.active_tab = ActiveTab::ExitLab;
        let egress_port = self.config.mitm.egress_socks_port;
        let slot = Arc::clone(&self.unlock_slot);
        self.status_banner = crate::i18n::t1(
            "正在检测节点 [{0}] 的 8 项流媒体与 AI 解锁...",
            &(node_tag),
        );
        self.tokio_rt.spawn(async move {
            let report =
                probe_service_unlocks_via_socks5(egress_port, &node_tag, Some(node_tag.clone()))
                    .await;
            if let Ok(mut g) = slot.write() {
                *g = Some(report);
            }
        });
    }

    pub fn quick_add_process_rule(&mut self, process_name: &str, target: &str) {
        let proc_clean = process_name.trim();
        if proc_clean.is_empty() {
            return;
        }
        if let Some(existing) = self.config.app_rules.iter_mut().find(|r| {
            matches!(&r.matcher, AppMatcher::ProcessName(p) if p.eq_ignore_ascii_case(proc_clean))
        }) {
            existing.enabled = true;
            existing.target_outbound = target.to_string();
        } else {
            self.config.app_rules.insert(
                0,
                AppRule {
                    id: Uuid::new_v4().to_string(),
                    display_name: proc_clean.to_string(),
                    matcher: AppMatcher::ProcessName(proc_clean.to_string()),
                    extra_matchers: Vec::new(),
                    target_outbound: target.to_string(),
                    mitm_enabled: false,
                    enabled: true,
                },
            );
        }
        self.context_menu = None;
        self.push_toast(
            ToastLevel::Success,
            crate::i18n::t2("已设置进程规则: {0} → {1}", &(proc_clean), &(target)),
        );
        self.recompile();
    }

    pub fn import_captures_har(&mut self) {
        let Some(path) = pick_text_file_native(crate::i18n::t("选择 HAR (.har / .json) 抓包文件导入")) else {
            return;
        };
        let Ok(raw) = std::fs::read_to_string(&path) else {
            self.push_toast(ToastLevel::Error, crate::i18n::t1("无法读取文件: {0}", &(path)));
            return;
        };
        match import_har(&raw) {
            Ok(list) if !list.is_empty() => {
                let mut first_id = None;
                let count = list.len();
                if let Ok(mut st) = self.capture_store.write() {
                    for ex in list {
                        let stored = st.push_existing(ex);
                        if first_id.is_none() {
                            first_id = Some(stored.id);
                        }
                    }
                }
                if first_id.is_some() {
                    self.selected_capture_id = first_id;
                    self.active_tab = ActiveTab::Capture;
                    self.capture_sub_tab = CaptureSubTab::Flows;
                }
                self.push_toast(
                    ToastLevel::Success,
                    crate::i18n::t1("已导入 {0} 条 HAR 会话记录", &(count)),
                );
            }
            Ok(_) => self.push_toast(ToastLevel::Warn, crate::i18n::t("HAR 文件中没有有效记录")),
            Err(e) => self.push_toast(ToastLevel::Error, crate::i18n::t1("HAR 导入失败: {0}", &(e))),
        }
    }

    pub fn set_diff_base_capture(&mut self, ex: CapturedExchange) {
        let label = format!("{} {}", ex.method, ex.path);
        self.diff_base_capture = Some(ex);
        self.context_menu = None;
        self.push_toast(ToastLevel::Info, crate::i18n::t1("已设为 Diff 基准 (A): {0}", &(label)));
    }

    pub fn compare_capture_with_base(&mut self, ex: &CapturedExchange, cx: &mut Context<Self>) {
        let Some(base) = self.diff_base_capture.clone() else {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("请先右键一条记录「设为 Diff 基准 (A)」"));
            return;
        };
        let fmt_ex = |e: &CapturedExchange| -> String {
            let hdrs = e
                .resp_headers
                .iter()
                .map(|(k, v)| format!("{}: {}", k, v))
                .collect::<Vec<_>>()
                .join("\n");
            format!(
                "{} {}://{}{}\nHTTP {} ({} ms)\n{}\n\n{}",
                e.method, e.scheme, e.host, e.path, e.status, e.duration_ms, hdrs, e.resp_body_preview
            )
        };
        let left = fmt_ex(&base);
        let right = fmt_ex(ex);
        self.diff_left_input
            .update(cx, |tf, cx| tf.set_value(left.clone(), cx));
        self.diff_right_input
            .update(cx, |tf, cx| tf.set_value(right.clone(), cx));
        self.diff_lines = compute_line_diff(&left, &right);
        self.context_menu = None;
        self.active_tab = ActiveTab::Toolkit;
        self.toolkit_sub_tab = ToolkitSubTab::DecoderDiff;
        self.push_toast(ToastLevel::Success, crate::i18n::t("已生成两条抓包记录的 Header + Body 对比"));
    }

    pub fn pick_map_local_file(&mut self, cx: &mut Context<Self>) {
        if let Some(p) = pick_text_file_native(crate::i18n::t("选择 Map Local 本地响应文件")) {
            self.rw_map_local_file_input
                .update(cx, |tf, cx| tf.set_value(p, cx));
        }
    }

    pub fn run_mtr_probe(&mut self, cx: &Context<Self>) {
        if self.mtr_running {
            return;
        }
        let target = self.mtr_target_input.read(cx).value().trim().to_string();
        if target.is_empty() {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("请输入目标域名或 IP"));
            return;
        }
        let port = self
            .mtr_port_input
            .read(cx)
            .value()
            .trim()
            .parse::<u16>()
            .unwrap_or(443)
            .max(1);
        let proxy_addr = self
            .mtr_via_proxy
            .then(|| format!("127.0.0.1:{}", self.config.mixed_port).parse().ok())
            .flatten();
        self.mtr_running = true;
        self.status_banner = crate::i18n::t2("正在执行 MTR 路径与抖动探测: {0}:{1} ...", &(target), &(port));
        let slot = Arc::clone(&self.mtr_slot);
        self.tokio_rt.spawn(async move {
            let rep = run_mtr_and_ping(&target, port, 6, proxy_addr).await;
            if let Ok(mut g) = slot.write() {
                *g = Some(rep);
            }
        });
    }

    pub fn run_http_waterfall_probe(&mut self, cx: &Context<Self>) {
        if self.waterfall_running {
            return;
        }
        let url = self.bench_url_input.read(cx).value().trim().to_string();
        if url.is_empty() {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("请输入完整 HTTP/HTTPS URL"));
            return;
        }
        let proxy_addr = self
            .bench_via_proxy
            .then(|| format!("127.0.0.1:{}", self.config.mixed_port).parse().ok())
            .flatten();
        self.waterfall_running = true;
        self.status_banner = crate::i18n::t1("正在分析 HTTP 耗时瀑布与安全头: {0}", &(url));
        let slot = Arc::clone(&self.waterfall_slot);
        self.tokio_rt.spawn(async move {
            let res = inspect_http_waterfall(&url, proxy_addr)
                .await
                .map_err(|e| e.to_string());
            if let Ok(mut g) = slot.write() {
                *g = Some(res);
            }
        });
    }

    pub fn run_http_bench_probe(&mut self, cx: &Context<Self>) {
        if self.bench_running {
            return;
        }
        let url = self.bench_url_input.read(cx).value().trim().to_string();
        if url.is_empty() {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("请输入压测 URL"));
            return;
        }
        let conc = self
            .bench_conc_input
            .read(cx)
            .value()
            .trim()
            .parse::<usize>()
            .unwrap_or(8);
        let total = self
            .bench_total_input
            .read(cx)
            .value()
            .trim()
            .parse::<usize>()
            .unwrap_or(40);
        let proxy_addr = self
            .bench_via_proxy
            .then(|| format!("127.0.0.1:{}", self.config.mixed_port).parse().ok())
            .flatten();
        self.bench_running = true;
        self.status_banner = crate::i18n::t3("正在压测 {0} (并发 {1} / 总计 {2})...", &(url), &(conc), &(total));
        let slot = Arc::clone(&self.bench_slot);
        self.tokio_rt.spawn(async move {
            let res = run_http_benchmark(&url, "GET", conc, total, proxy_addr)
                .await
                .map_err(|e| e.to_string());
            if let Ok(mut g) = slot.write() {
                *g = Some(res);
            }
        });
    }

    pub fn toggle_ws_client(&mut self, cx: &Context<Self>) {
        if let Some(h) = self.ws_handle.take() {
            h.stop();
            self.status_banner = crate::i18n::t("WebSocket 调试连接已断开").into();
            return;
        }
        if self.ws_connecting {
            return;
        }
        let url = self.ws_url_input.read(cx).value().trim().to_string();
        if url.is_empty() {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("请输入 ws:// 或 wss:// 地址"));
            return;
        }
        let proxy_addr = self
            .ws_via_proxy
            .then(|| format!("127.0.0.1:{}", self.config.mixed_port).parse().ok())
            .flatten();
        let msgs = Arc::clone(&self.ws_messages);
        if let Ok(mut g) = msgs.write() {
            g.clear();
        }
        self.ws_connecting = true;
        self.status_banner = crate::i18n::t1("正在异步连接 WebSocket: {0} ...", &(url));
        let slot = Arc::clone(&self.ws_connect_slot);
        self.tokio_rt.spawn(async move {
            let res = connect_ws_client(&url, proxy_addr, msgs)
                .await
                .map_err(|e| e.to_string());
            if let Ok(mut g) = slot.write() {
                *g = Some(res);
            }
        });
    }

    pub fn send_ws_text_now(&mut self, cx: &Context<Self>) {
        let Some(ref h) = self.ws_handle else {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("请先建立 WebSocket 连接"));
            return;
        };
        let payload = self.ws_send_input.read(cx).value().to_string();
        if !payload.is_empty() && !h.send_text(payload) {
            self.push_toast(ToastLevel::Error, crate::i18n::t("发送失败：连接已关闭"));
        }
    }

    pub fn send_ws_ping_now(&mut self) {
        if let Some(ref h) = self.ws_handle {
            let _ = h.send_ping();
        }
    }

    pub fn toggle_sse_client(&mut self, cx: &Context<Self>) {
        if let Some(h) = self.sse_handle.take() {
            h.stop();
            self.status_banner = crate::i18n::t("SSE 监听已停止").into();
            return;
        }
        if self.sse_connecting {
            return;
        }
        let url = self.ws_url_input.read(cx).value().trim().to_string();
        if url.is_empty() {
            self.push_toast(ToastLevel::Warn, crate::i18n::t("请输入 SSE http(s):// 地址"));
            return;
        }
        let proxy_addr = self
            .ws_via_proxy
            .then(|| format!("127.0.0.1:{}", self.config.mixed_port).parse().ok())
            .flatten();
        let events = Arc::clone(&self.sse_events);
        if let Ok(mut g) = events.write() {
            g.clear();
        }
        self.sse_connecting = true;
        self.status_banner = crate::i18n::t1("正在异步连接 SSE: {0} ...", &(url));
        let slot = Arc::clone(&self.sse_connect_slot);
        self.tokio_rt.spawn(async move {
            let res = connect_sse_client(&url, proxy_addr, events)
                .await
                .map_err(|e| e.to_string());
            if let Ok(mut g) = slot.write() {
                *g = Some(res);
            }
        });
    }

    pub fn pick_local_srv_dir(&mut self, cx: &mut Context<Self>) {
        if let Some(dir) = pick_directory_native(crate::i18n::t("选择要通过局域网共享的本地目录")) {
            self.local_srv_dir_input
                .update(cx, |tf, cx| tf.set_value(dir, cx));
        }
    }

    pub fn toggle_local_server(&mut self, cx: &Context<Self>) {
        if let Some(h) = self.local_srv_handle.take() {
            h.stop();
            self.local_srv_addr = None;
            self.status_banner = crate::i18n::t("本地 Webhook / 文件服务已停止").into();
            return;
        }
        let port = self
            .local_srv_port_input
            .read(cx)
            .value()
            .trim()
            .parse::<u16>()
            .unwrap_or(18999);
        let bind_host = if self.config.allow_lan {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        };
        let Ok(bind_addr) = format!("{}:{}", bind_host, port).parse::<SocketAddr>() else {
            self.push_toast(ToastLevel::Error, crate::i18n::t("监听端口无效"));
            return;
        };
        let mode = if self.local_srv_mode_static {
            let dir = self.local_srv_dir_input.read(cx).value().trim().to_string();
            if dir.is_empty() {
                self.push_toast(ToastLevel::Warn, crate::i18n::t("请先选择要共享的本地目录"));
                return;
            }
            LocalServerMode::StaticDir {
                root: PathBuf::from(dir),
            }
        } else {
            let status = self
                .local_srv_status_input
                .read(cx)
                .value()
                .trim()
                .parse::<u16>()
                .unwrap_or(200);
            let response_body = self.local_srv_body_input.read(cx).value().to_string();
            LocalServerMode::Webhook {
                status,
                response_body,
            }
        };
        let hits = Arc::clone(&self.webhook_hits);
        match self.tokio_rt.block_on(start_local_http_server(bind_addr, mode, hits)) {
            Ok(h) => {
                let addr = format!(
                    "http://{}:{}",
                    if self.config.allow_lan {
                        self.lan_ip.as_deref().unwrap_or("127.0.0.1")
                    } else {
                        "127.0.0.1"
                    },
                    h.local_addr().port()
                );
                self.local_srv_addr = Some(addr.clone());
                self.local_srv_handle = Some(h);
                self.push_toast(ToastLevel::Success, crate::i18n::t1("本地服务已启动: {0}", &(addr)));
            }
            Err(e) => self.push_toast(ToastLevel::Error, crate::i18n::t1("启动失败: {0}", &(e))),
        }
    }

    pub fn send_webhook_hit_to_repeater(&mut self, hit: &WebhookHit, cx: &mut Context<Self>) {
        let base = self.local_srv_addr.clone().unwrap_or_else(|| "http://127.0.0.1:18999".into());
        self.rep_method = hit.method.clone();
        self.rep_url_input
            .update(cx, |tf, cx| tf.set_value(format!("{}{}", base, hit.path), cx));
        let hdrs = hit
            .headers
            .iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("content-length"))
            .map(|(k, v)| format!("{}: {}", k, v))
            .collect::<Vec<_>>()
            .join("; ");
        self.rep_headers_input.update(cx, |tf, cx| tf.set_value(hdrs, cx));
        self.rep_body_input
            .update(cx, |tf, cx| tf.set_value(hit.body.clone(), cx));
        self.active_tab = ActiveTab::Capture;
        self.capture_sub_tab = CaptureSubTab::Repeater;
    }

    pub fn run_cidr_calc(&mut self, cx: &Context<Self>) {
        let cidr = self.cidr_input.read(cx).value().trim().to_string();
        let ip = self.cidr_check_ip_input.read(cx).value().trim().to_string();
        self.cidr_result = Some(calculate_cidr(&cidr).map_err(|e| e.to_string()));
        self.cidr_contains_result = if ip.is_empty() {
            None
        } else {
            Some(match check_ip_in_cidr(&ip, &cidr) {
                Ok(true) => crate::i18n::t2("✓ {0} 属于 {1}", &(ip), &(cidr)),
                Ok(false) => crate::i18n::t2("✗ {0} 不在 {1} 内", &(ip), &(cidr)),
                Err(e) => crate::i18n::t1("检测错误: {0}", &(e)),
            })
        };
    }

    pub fn run_rdap_lookup(&mut self, cx: &Context<Self>) {
        if self.rdap_running {
            return;
        }
        let query = self.rdap_query_input.read(cx).value().trim().to_string();
        if query.is_empty() {
            return;
        }
        let proxy_addr = self
            .config
            .proxy_enabled
            .then(|| format!("127.0.0.1:{}", self.config.mixed_port).parse().ok())
            .flatten();
        self.rdap_running = true;
        let slot = Arc::clone(&self.rdap_slot);
        self.status_banner = crate::i18n::t1("正在查询 RDAP / WHOIS: {0} ...", &(query));
        self.tokio_rt.spawn(async move {
            let res = lookup_rdap(&query, proxy_addr)
                .await
                .map_err(|e| e.to_string());
            if let Ok(mut g) = slot.write() {
                *g = Some(res);
            }
        });
    }

    pub fn run_lan_discovery(&mut self) {
        if self.lan_scanning {
            return;
        }
        self.lan_scanning = true;
        self.status_banner = crate::i18n::t("正在扫描局域网活跃设备与常用端口...").into();
        let slot = Arc::clone(&self.lan_scan_slot);
        self.tokio_rt.spawn(async move {
            let hosts = discover_lan_hosts().await;
            if let Ok(mut g) = slot.write() {
                *g = Some(hosts);
            }
        });
    }

    pub fn send_wol_now(&mut self, cx: &Context<Self>) {
        let mac = self.wol_mac_input.read(cx).value().trim().to_string();
        let bcast = self.wol_bcast_input.read(cx).value().trim().to_string();
        match send_wake_on_lan(&mac, &bcast, 9) {
            Ok(msg) => self.push_toast(ToastLevel::Success, msg),
            Err(e) => self.push_toast(ToastLevel::Error, crate::i18n::t1("唤醒失败: {0}", &(e))),
        }
    }
}

fn parse_kv_pairs(raw: &str) -> Vec<(String, String)> {
    raw.split([';', '\n'])
        .filter_map(|seg| {
            let (k, v) = seg.split_once(':')?;
            let kt = k.trim();
            if kt.is_empty() {
                None
            } else {
                Some((kt.to_string(), v.trim().to_string()))
            }
        })
        .collect()
}

impl NetPrismApp {
    /// Idempotent teardown invoked from both `cx.on_app_quit` and `Drop`.
    pub fn shutdown_cleanly(&mut self) {
        if self.shutdown_done {
            return;
        }
        self.shutdown_done = true;
        if let Some(handle) = self.mitm_handle.take() {
            handle.stop();
        }
        if let Some(dns_h) = self.dns_capture_handle.take() {
            dns_h.stop();
        }
        if let Some(ph) = self.ponte_handle.take() {
            ph.stop();
        }
        if let Some(wh) = self.ws_handle.take() {
            wh.stop();
        }
        if let Some(sh) = self.sse_handle.take() {
            sh.stop();
        }
        if let Some(lh) = self.local_srv_handle.take() {
            lh.stop();
        }
        for fwd in self.port_forward_mgr.list() {
            self.port_forward_mgr.stop_forward(&fwd.id);
        }
        if tokio::runtime::Handle::try_current().is_err() {
            let sup = Arc::clone(&self.supervisor);
            let was_enabled = self.config.proxy_enabled;
            self.tokio_rt.block_on(async move {
                if was_enabled && DaemonClient::is_available() {
                    let _ = DaemonClient::send(&DaemonRequest::Stop).await;
                }
                sup.lock().await.stop().await;
            });
        }
        if self.system_proxy_applied {
            self.system_proxy_applied = false;
            let _ = apply_system_proxy_with_bypass(
                "127.0.0.1",
                self.config.mixed_port,
                false,
                &self.config.system_proxy_bypass,
            );
            sync_sys_proxy_lockfile(&self.data_dir, false, self.config.mixed_port);
        }
    }
}

impl Drop for NetPrismApp {
    fn drop(&mut self) {
        self.shutdown_cleanly();
    }
}

fn resolve_wp_path(wallpapers_dir: &Option<PathBuf>, config: &AppConfig) -> Option<PathBuf> {
    match config.ui.wallpaper_preset.as_str() {
        "none" => None,
        "custom" => config
            .ui
            .custom_wallpaper_path
            .as_ref()
            .map(PathBuf::from)
            .filter(|p| p.exists()),
        "comic-pop" => wallpapers_dir
            .as_ref()
            .map(|d| d.join("comic-pop.png"))
            .filter(|p| p.exists()),
        "sakura-anime" => wallpapers_dir
            .as_ref()
            .map(|d| d.join("sakura-anime.png"))
            .filter(|p| p.exists()),
        "cyber-neon" => wallpapers_dir
            .as_ref()
            .map(|d| d.join("cyber-neon.png"))
            .filter(|p| p.exists()),
        _ => None,
    }
}

/// Detects whether a pasted string refers to an existing local file path
/// (`/path/to/file`, `~/file`, `file:///path`, or `C:\path\file`).
fn resolve_local_file_path(raw: &str) -> Option<PathBuf> {
    let s = raw.trim().trim_matches('"').trim_matches('\'');
    if s.is_empty() || s.contains('\n') || s.contains('\r') {
        return None;
    }
    if let Some(rest) = s.strip_prefix("file://") {
        let cleaned = rest.strip_prefix("localhost").unwrap_or(rest);
        let p = PathBuf::from(cleaned);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(rest) = s.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            let p = PathBuf::from(home).join(rest);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let bytes = s.as_bytes();
    let is_win_abs = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    if s.starts_with('/') || is_win_abs {
        let p = PathBuf::from(s);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}
