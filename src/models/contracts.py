"""
Contract-first Pydantic V2 models for Purger API, scanner, cleaner, and SQLite state.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class StrictContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class DriveStat(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    drive: str
    total_bytes: int = Field(..., ge=0)
    used_bytes: int = Field(..., ge=0)
    free_bytes: int = Field(..., ge=0)
    used_pct: float = Field(..., ge=0.0, le=100.0)

    @field_validator("used_pct")
    @classmethod
    def check_finite_pct(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("used_pct must be finite")
        return value


class RuleView(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    name: str
    category: str
    description: str
    target_path: str
    delete_mode: Literal["permanent", "recycle_bin"]
    scope: Literal["user"] = "user"
    enabled_manual: bool
    enabled_scan: bool
    exists_on_disk: bool = False
    size_bytes: int = Field(default=0, ge=0)
    file_count: int = Field(default=0, ge=0)


class DrilldownNode(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    path: str
    name: str
    is_dir: bool
    size_bytes: int = Field(..., ge=0)
    file_count: int = Field(..., ge=0)
    protected: bool
    protection_reason: str | None = None
    matched_rule_id: str | None = None


class ScanSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scan_id: str
    created_at: datetime
    trigger_source: Literal["manual", "weekly_logon", "cli"]
    drives: list[DriveStat]
    rules: list[RuleView]
    top_items: list[DrilldownNode]
    total_reclaimable_bytes: int = Field(..., ge=0)
    duration_ms: float = Field(..., ge=0.0)

    @field_validator("created_at")
    @classmethod
    def require_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("created_at must be timezone-aware")
        return value.astimezone(timezone.utc)


class BrowseResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    current_path: str
    parent_path: str | None
    protected: bool
    protection_reason: str | None
    children: list[DrilldownNode]


class RuleToggleRequest(StrictContractModel):
    enabled_manual: bool | None = None
    enabled_scan: bool | None = None


class AppSettingsView(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    weekly_scan_enabled: bool
    weekly_cooldown_days: int = Field(..., ge=1, le=90)
    last_weekly_scan_at: datetime | None = None
    notify_threshold_gb: float = Field(..., ge=0.1, le=500.0)
    task_scheduler_installed: bool = False


class SettingsUpdateRequest(StrictContractModel):
    weekly_scan_enabled: bool | None = None
    weekly_cooldown_days: int | None = Field(default=None, ge=1, le=90)
    notify_threshold_gb: float | None = Field(default=None, ge=0.1, le=500.0)

    @field_validator("notify_threshold_gb")
    @classmethod
    def finite_thresh(cls, value: float | None) -> float | None:
        if value is not None and not math.isfinite(value):
            raise ValueError("notify_threshold_gb must be finite")
        return value


class CleanRequest(StrictContractModel):
    scan_id: str = Field(..., min_length=8, max_length=64)
    rule_ids: list[str] = Field(default_factory=list, max_length=100)
    manual_paths: list[str] = Field(default_factory=list, max_length=200)
    manual_delete_mode: Literal["recycle_bin", "permanent"] = "recycle_bin"


class CleanItemOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    mode: Literal["permanent", "recycle_bin"]
    bytes_freed: int = Field(..., ge=0)
    removed_count: int = Field(..., ge=0)
    skipped_locked_count: int = Field(..., ge=0)
    errors: list[str] = Field(default_factory=list)


class CleanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    audit_id: str
    scan_id: str
    total_bytes_freed: int = Field(..., ge=0)
    total_removed_count: int = Field(..., ge=0)
    total_skipped_locked: int = Field(..., ge=0)
    outcomes: list[CleanItemOutcome]


class AuditRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    audit_id: str
    created_at: datetime
    trigger_source: str
    summary: str
    bytes_freed: int = Field(..., ge=0)
    removed_count: int = Field(..., ge=0)
    skipped_locked_count: int = Field(..., ge=0)
    error_count: int = Field(..., ge=0)


class FolderMetadataInspect(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    path: str
    exists: bool
    is_dir: bool
    protected: bool
    protection_reason: str | None = None
    total_bytes: int = Field(default=0, ge=0)
    file_count: int = Field(default=0, ge=0)
    direct_child_count: int = Field(default=0, ge=0)
    top_extensions: list[str] = Field(default_factory=list)
    sample_child_names: list[str] = Field(default_factory=list)
    matched_rule_id: str | None = None


class SnapshotDeltaItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    path_or_id: str
    name: str
    previous_bytes: int = Field(..., ge=0)
    current_bytes: int = Field(..., ge=0)
    delta_bytes: int


class SnapshotDiffResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    has_baseline: bool
    latest_scan_id: str | None = None
    previous_scan_id: str | None = None
    reclaimable_delta_bytes: int = 0
    growing_items: list[SnapshotDeltaItem] = Field(default_factory=list)
    growing_rules: list[SnapshotDeltaItem] = Field(default_factory=list)
    summary: str


class RelocationSuggestion(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: str
    env_var: str
    current_path: str
    current_bytes: int = Field(..., ge=0)
    target_root: str
    reason: str
    command_hint: str


class AIStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    ollama_reachable: bool
    ollama_host: str
    configured_model: str
    installed_models: list[str] = Field(default_factory=list)
    model_ready: bool
    reason: str


class AIAskRequest(StrictContractModel):
    question: str = Field(..., min_length=2, max_length=2000)
    target_path: str | None = Field(default=None, max_length=512)
    model: str | None = Field(default=None, max_length=128)


class AgentTraceStep(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    step: str
    status: Literal["ok", "skipped", "blocked"]
    detail: str


class AIAskResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    answer: str
    used_llm: bool
    model: str | None = None
    ollama_available: bool
    mode: Literal["langgraph_ollama", "byok_llm"]
    inspection: FolderMetadataInspect | None = None
    snapshot_diff: SnapshotDiffResponse | None = None
    relocations: list[RelocationSuggestion] = Field(default_factory=list)
    proposed_plan: CleanRequest | None = None
    warnings: list[str] = Field(default_factory=list)
    trace: list[AgentTraceStep] = Field(default_factory=list)


class PersistenceItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    platform_id: Literal["windows", "darwin", "linux"]
    scope: Literal["user", "system"]
    kind: Literal[
        "registry_run",
        "startup_folder",
        "scheduled_task",
        "launchd",
        "systemd_user",
        "xdg_autostart",
    ]
    name: str
    command: str
    target_path: str | None = None
    location: str
    target_exists: bool
    risk_level: Literal["info", "warning", "high"]
    risk_reason: str | None = None
    can_disable: bool
    enabled: bool = True


class PersistenceAuditResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    items: list[PersistenceItem]
    summary: str


class PersistenceToggleRequest(StrictContractModel):
    location: str = Field(..., min_length=2, max_length=512)
    enable: bool = False


class SecretFinding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    rule_name: str
    severity: Literal["high", "medium"]
    source_kind: Literal["shell_history", "env_file", "ssh_permissions"]
    file_path: str
    line_number: int | None = None
    redacted_preview: str
    remediation_action: Literal["scrub_history_line", "fix_permissions", "review_manual"]
    description: str
    playbook: list[str] = Field(default_factory=list)


class SecretScanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    findings: list[SecretFinding]
    scanned_files_count: int = Field(..., ge=0)
    warnings: list[str] = Field(default_factory=list)
    summary: str


class SecretRemediateRequest(StrictContractModel):
    file_path: str = Field(..., min_length=2, max_length=512)
    action: Literal["scrub_history_line", "fix_permissions"]
    line_number: int | None = Field(default=None, ge=1)


class StaleDevArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    path: str
    artifact_type: Literal["node_modules", ".venv", "venv", "target", ".gradle", "__pycache__"]
    project_root: str
    manifest_file: str
    size_bytes: int = Field(..., ge=0)
    file_count: int = Field(..., ge=0)
    days_stale: int = Field(..., ge=0)
    last_modified_at: datetime
    reclaim_mode: Literal["recycle_bin"] = "recycle_bin"


class StaleDevScanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    artifacts: list[StaleDevArtifact]
    total_bytes: int = Field(..., ge=0)
    stale_days_threshold: int = Field(..., ge=1)
    warnings: list[str] = Field(default_factory=list)
    summary: str


class StaleArtifactCleanRequest(StrictContractModel):
    artifact_paths: list[str] = Field(..., min_length=1, max_length=100)
    stale_days_threshold: int = Field(default=60, ge=1, le=3650)


class PlatformBloatItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: Literal["docker", "wsl", "xcode", "podman", "containers"]
    name: str
    path: str | None = None
    size_bytes: int = Field(..., ge=0)
    reclaimable_hint: str
    command_hint: str | None = None
    safe_to_auto_run: bool = False


class PlatformBloatResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    platform_id: Literal["windows", "darwin", "linux"]
    items: list[PlatformBloatItem]
    total_bytes: int = Field(..., ge=0)
    warnings: list[str] = Field(default_factory=list)
    summary: str


class AIReportRequest(StrictContractModel):
    title: str = Field(
        default="Purger Security & Storage Audit Report",
        min_length=3,
        max_length=120,
    )
    include_llm_summary: bool = True


class AIReportResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    markdown: str
    generated_at: datetime
    used_llm: bool
    model: str | None = None
    warnings: list[str] = Field(default_factory=list)


class PersistenceExplainRequest(StrictContractModel):
    name: str = Field(..., min_length=1, max_length=256)
    command: str = Field(..., min_length=1, max_length=1024)
    target_path: str | None = Field(default=None, max_length=512)
    scope: Literal["user", "system"] = "user"
    risk_level: Literal["info", "warning", "high"] = "info"
    risk_reason: str | None = None


class PersistenceExplainResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    verdict: Literal["likely_benign", "review_recommended", "high_risk"]
    explanation: str
    publisher_hint: str
    used_llm: bool
    model: str | None = None


class LockHolderItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    pid: int
    process_name: str
    executable: str | None = None
    locked_path: str


class LockResolveResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    holders: list[LockHolderItem]
    checked_paths: list[str]
    warnings: list[str] = Field(default_factory=list)
    advice: str


class OrphanLeftoverItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    folder_name: str
    path: str
    size_bytes: int = Field(..., ge=0)
    file_count: int = Field(..., ge=0)
    days_untouched: int = Field(..., ge=0)
    reason: str
    reclaim_mode: Literal["recycle_bin"] = "recycle_bin"


class OrphanScanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    orphans: list[OrphanLeftoverItem]
    total_bytes: int = Field(..., ge=0)
    summary: str


class OrphanRecycleRequest(StrictContractModel):
    paths: list[str] = Field(..., min_length=1, max_length=50)


class DuplicateFileGroup(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    sha256_prefix: str
    file_size: int = Field(..., ge=0)
    reclaimable_bytes: int = Field(..., ge=0)
    paths: list[str]


class NearDuplicateItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["version_variant", "extracted_archive_overlap"]
    primary_path: str
    duplicate_or_archive_path: str
    similarity: float = Field(..., ge=0.0, le=1.0)
    reclaimable_bytes: int = Field(..., ge=0)
    reason: str


class DuplicateScanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scanned_root: str
    exact_groups: list[DuplicateFileGroup]
    near_duplicates: list[NearDuplicateItem]
    total_reclaimable_bytes: int = Field(..., ge=0)
    used_embeddings: bool = False
    summary: str


class DriveForecastItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    drive: str
    free_bytes: int = Field(..., ge=0)
    daily_growth_bytes: float
    days_until_critical: int | None = None
    top_driver: str | None = None
    narrative: str


class ExhaustionForecastResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    has_trend: bool
    snapshots_analyzed: int = Field(..., ge=0)
    forecasts: list[DriveForecastItem]
    weekly_digest: str


class BlastRadiusEstimate(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target_count: int = Field(..., ge=0)
    total_bytes: int = Field(..., ge=0)
    total_files: int = Field(..., ge=0)
    reclaim_mode: Literal["recycle_bin", "permanent"]
    rebuild_commands: list[str]
    estimated_rebuild_minutes: int = Field(..., ge=1)
    safe_summary: str


class CrossRepoDupItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    ecosystem: Literal["node", "python", "rust", "java"]
    project_count: int = Field(..., ge=1)
    total_bytes: int = Field(..., ge=0)
    estimated_savings_bytes: int = Field(..., ge=0)
    project_roots: list[str]
    recommendation: str


class CrossRepoDupResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    clusters: list[CrossRepoDupItem]
    total_estimated_savings_bytes: int = Field(..., ge=0)
    summary: str


class CustomRuleCompileRequest(StrictContractModel):
    instruction: str = Field(..., min_length=4, max_length=600)
    save: bool = False


class CustomRuleProposal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    name: str
    category: str
    description: str
    target_path: str
    delete_mode: Literal["recycle_bin", "permanent"] = "recycle_bin"
    preview_bytes: int = Field(..., ge=0)
    preview_files: int = Field(..., ge=0)
    protected: bool
    protection_reason: str | None = None
    saved: bool = False
    used_llm: bool = False


class PreflightResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    ok: bool
    required_gb: float
    primary_drive: str
    free_gb: float
    shortfall_gb: float
    reclaimable_gb: float
    proposed_plan: CleanRequest | None = None
    summary: str


class CommunityRuleItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    name: str
    category: str
    platform_id: Literal["windows", "darwin", "linux"]
    relative_to: Literal["cache_root", "user_home", "data_root"]
    relative_path: str
    delete_mode: Literal["recycle_bin", "permanent"]
    description: str
    verified_safe: bool
    safety_note: str | None = None


class FleetNodeSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    node_id: str = Field(..., min_length=2, max_length=80)
    hostname: str = Field(..., min_length=1, max_length=120)
    platform_id: Literal["windows", "darwin", "linux"]
    recorded_at: datetime
    drives: list[DriveStat]
    reclaimable_bytes: int = Field(..., ge=0)
    flagged_persistence_count: int = Field(..., ge=0)
    secret_findings_count: int = Field(..., ge=0)

    @field_validator("recorded_at")
    @classmethod
    def require_utc_recorded_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


class FleetSummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    nodes: list[FleetNodeSnapshot]
    total_reclaimable_bytes: int = Field(..., ge=0)
    summary: str


class APFSVolumeBreakdown(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    device: str
    role: str
    name: str
    mount_point: str | None = None
    consumed_bytes: int = Field(..., ge=0)
    share_pct: float = Field(..., ge=0.0, le=100.0)


class ProcessMemoryItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    pid: int = Field(..., ge=0)
    name: str
    rss_bytes: int = Field(..., ge=0)
    memory_pct: float = Field(..., ge=0.0, le=100.0)


class SystemSpaceBreakdownResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    platform_id: Literal["windows", "darwin", "linux"]
    container_total_bytes: int = Field(..., ge=0)
    container_used_bytes: int = Field(..., ge=0)
    container_free_bytes: int = Field(..., ge=0)
    container_used_pct: float = Field(..., ge=0.0, le=100.0)
    swap_total_bytes: int = Field(..., ge=0)
    swap_used_bytes: int = Field(..., ge=0)
    swap_free_bytes: int = Field(..., ge=0)
    apfs_volumes: list[APFSVolumeBreakdown] = Field(default_factory=list)
    os_update_snapshots: list[str] = Field(default_factory=list)
    time_machine_snapshots: list[str] = Field(default_factory=list)
    tcc_unreadable_dirs: list[str] = Field(default_factory=list)
    top_memory_processes: list[ProcessMemoryItem] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    summary: str


class DefenseStatusItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    component: str
    status: Literal["enabled", "disabled", "unknown", "unavailable"]
    detail: str


class DownloadRiskItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    path: str
    filename: str
    size_bytes: int = Field(..., ge=0)
    sha256_prefix: str | None = None
    risk_level: Literal["low", "medium", "high"]
    reasons: list[str] = Field(default_factory=list)


class ArchiveSafetyReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    archive_path: str
    format: Literal["zip", "tar", "unknown"]
    safe: bool
    entry_count: int = Field(..., ge=0)
    compressed_bytes: int = Field(..., ge=0)
    uncompressed_bytes: int = Field(..., ge=0)
    compression_ratio: float = Field(..., ge=0.0)
    findings: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    summary: str


class BrowserExtensionRiskItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    browser: str
    extension_id: str
    name: str
    version: str
    risk_level: Literal["low", "medium", "high"]
    high_risk_permissions: list[str] = Field(default_factory=list)
    manifest_path: str


class PersistenceDriftItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    change: Literal["added", "modified", "risk_elevated", "removed"]
    item_id: str
    name: str
    location: str
    risk_level: Literal["info", "warning", "high"]
    detail: str


class CybershieldAuditResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    platform_id: Literal["windows", "darwin", "linux"]
    defenses: list[DefenseStatusItem] = Field(default_factory=list)
    download_risks: list[DownloadRiskItem] = Field(default_factory=list)
    browser_extensions: list[BrowserExtensionRiskItem] = Field(default_factory=list)
    persistence_drift: list[PersistenceDriftItem] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    summary: str
