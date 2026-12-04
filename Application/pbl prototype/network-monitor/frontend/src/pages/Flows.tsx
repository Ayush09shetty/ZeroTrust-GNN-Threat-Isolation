import { useCallback, useEffect, useMemo, useState } from "react";
import {
  ArrowDownRight,
  ArrowUpRight,
  ChevronDown,
  Clock,
  Database,
  Filter,
  Layers,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  X,
} from "lucide-react";
import api from "../utils/api";
import "./ModulePages.css";
import "./Flows.css";

type Flow = {
  id: number;
  src_ip: string;
  dst_ip: string;
  src_port: number | null;
  dst_port: number | null;
  protocol: string;
  packets: number;
  bytes: number;
  duration: number;
  timestamp: string;
};

const formatBytes = (bytes: number): string => {
  if (!bytes || bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`;
};

const Flows = () => {
  const [flows, setFlows] = useState<Flow[]>([]);
  const [loading, setLoading] = useState(true);
  const [isSyncing, setIsSyncing] = useState(false);
  const [hasEverLoaded, setHasEverLoaded] = useState(false);
  const [isStreaming, setIsStreaming] = useState(true);
  const [recentlyAddedIds, setRecentlyAddedIds] = useState<Set<number>>(new Set());
  const [newCountToast, setNewCountToast] = useState<number | null>(null);

  const [error, setError] = useState("");
  const [protocol, setProtocol] = useState("all");
  const [sourceIp, setSourceIp] = useState("");
  const [destinationIp, setDestinationIp] = useState("");
  const [timeRange, setTimeRange] = useState("");
  const [search, setSearch] = useState("");
  const [lastUpdated, setLastUpdated] = useState<string>("");

  const loadFlows = useCallback(
    async (options?: {
      overrideParams?: {
        protocol?: string;
        sourceIp?: string;
        destinationIp?: string;
        timeRange?: string;
      };
      silent?: boolean;
      replace?: boolean;
    }) => {
      const isSilent = options?.silent ?? false;
      const shouldReplace = options?.replace ?? false;

      if (!isSilent) {
        setLoading(true);
      } else {
        setIsSyncing(true);
      }
      setError("");

      try {
        const p = options?.overrideParams?.protocol ?? protocol;
        const s = options?.overrideParams?.sourceIp ?? sourceIp;
        const d = options?.overrideParams?.destinationIp ?? destinationIp;
        const t = options?.overrideParams?.timeRange ?? timeRange;

        const response = await api.get("/flows", {
          params: {
            protocol: p,
            source_ip: s,
            destination_ip: d,
            time_range: t,
          },
        });

        const incoming: Flow[] = response.data.flows ?? [];
        setLastUpdated(new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }));

        setFlows((prevFlows) => {
          if (shouldReplace || prevFlows.length === 0) {
            return incoming;
          }

          // Merge without reloading: detect newly captured flows
          const existingIds = new Set(prevFlows.map((f) => f.id));
          const trulyNew = incoming.filter((f) => !existingIds.has(f.id));

          if (trulyNew.length > 0) {
            const newIdSet = new Set(trulyNew.map((f) => f.id));

            setRecentlyAddedIds((prev) => {
              const combined = new Set(prev);
              newIdSet.forEach((id) => combined.add(id));
              return combined;
            });

            setNewCountToast(trulyNew.length);
            setTimeout(() => {
              setNewCountToast(null);
            }, 3000);

            setTimeout(() => {
              setRecentlyAddedIds((prev) => {
                const updated = new Set(prev);
                newIdSet.forEach((id) => updated.delete(id));
                return updated;
              });
            }, 2400);
          }

          const map = new Map<number, Flow>();
          incoming.forEach((f) => map.set(f.id, f));
          prevFlows.forEach((f) => {
            if (!map.has(f.id)) {
              map.set(f.id, f);
            }
          });

          return Array.from(map.values())
            .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
            .slice(0, 1000);
        });
      } catch {
        setError("Unable to load flow logs from the server.");
      } finally {
        setLoading(false);
        setIsSyncing(false);
        setHasEverLoaded(true);
      }
    },
    [protocol, sourceIp, destinationIp, timeRange],
  );

  useEffect(() => {
    loadFlows({ replace: true });
  }, [loadFlows]);

  useEffect(() => {
    if (!isStreaming) return;

    const timer = window.setInterval(() => {
      loadFlows({ silent: true });
    }, 8000);

    return () => window.clearInterval(timer);
  }, [loadFlows, isStreaming]);

  const filtered = useMemo(() => {
    const value = search.trim().toLowerCase();
    if (!value) return flows;
    return flows.filter((flow) =>
      [
        flow.src_ip,
        flow.dst_ip,
        flow.protocol,
        flow.src_port ? String(flow.src_port) : "",
        flow.dst_port ? String(flow.dst_port) : "",
      ].some((item) => String(item).toLowerCase().includes(value)),
    );
  }, [flows, search]);

  const stats = useMemo(() => {
    const totalPackets = flows.reduce((acc, f) => acc + (f.packets || 0), 0);
    const totalBytes = flows.reduce((acc, f) => acc + (f.bytes || 0), 0);
    const uniqueIps = new Set<string>();
    flows.forEach((f) => {
      if (f.src_ip) uniqueIps.add(f.src_ip);
      if (f.dst_ip) uniqueIps.add(f.dst_ip);
    });

    return {
      totalPackets,
      totalBytes,
      uniqueEndpoints: uniqueIps.size,
    };
  }, [flows]);

  const hasActiveFilters = useMemo(() => {
    return (
      protocol !== "all" ||
      Boolean(sourceIp.trim()) ||
      Boolean(destinationIp.trim()) ||
      Boolean(timeRange) ||
      Boolean(search.trim())
    );
  }, [protocol, sourceIp, destinationIp, timeRange, search]);

  const resetFilters = () => {
    setProtocol("all");
    setSourceIp("");
    setDestinationIp("");
    setTimeRange("");
    setSearch("");
    loadFlows({
      overrideParams: {
        protocol: "all",
        sourceIp: "",
        destinationIp: "",
        timeRange: "",
      },
      replace: true,
    });
  };

  const setQuickFilter = (type: "src" | "dst" | "protocol", val: string) => {
    if (type === "src") {
      setSourceIp(val);
      loadFlows({ overrideParams: { sourceIp: val }, replace: true });
    } else if (type === "dst") {
      setDestinationIp(val);
      loadFlows({ overrideParams: { destinationIp: val }, replace: true });
    } else if (type === "protocol") {
      setProtocol(val);
      loadFlows({ overrideParams: { protocol: val }, replace: true });
    }
  };

  const getProtocolClass = (prot: string) => {
    const p = (prot || "").toUpperCase();
    if (p === "TCP") return "tcp";
    if (p === "UDP") return "udp";
    if (p === "ICMP") return "icmp";
    return "other";
  };

  return (
    <div className="module-page flows-page">
      {/* 1. Clean, humanized header */}
      <div className="flows-header glass-panel">
        <div className="flows-header-title-wrap">
          <h2 className="flows-title">Network Flow Logs</h2>
          <p className="flows-subtitle">
            Real-time packet telemetry and connection metadata captured from PostgreSQL.
          </p>
        </div>

        <div className="flows-header-meta">
          <div className={`live-status-pill ${isStreaming ? "live" : "paused"}`}>
            <span className={`live-dot ${isStreaming ? "pulse" : "paused"}`}></span>
            <span>{isStreaming ? "Live Stream" : "Stream Paused"}</span>
          </div>

          <button
            className={`flows-btn-stream ${!isStreaming ? "paused" : ""}`}
            type="button"
            onClick={() => setIsStreaming((prev) => !prev)}
            title={isStreaming ? "Pause live stream" : "Resume live stream"}
          >
            {isStreaming ? (
              <>
                <Pause size={13} />
                <span>Pause</span>
              </>
            ) : (
              <>
                <Play size={13} />
                <span>Resume</span>
              </>
            )}
          </button>

          <button
            className="flows-btn-sync"
            type="button"
            onClick={() => loadFlows({ replace: false, silent: true })}
            disabled={loading || isSyncing}
            title="Fetch latest flows"
          >
            <RefreshCw size={13} className={loading || isSyncing ? "spin-icon" : ""} />
            <span>Sync</span>
          </button>
        </div>
      </div>

      {/* 2. Structured, ergonomic filter & search panel */}
      <div className="flows-control-panel glass-panel">
        <div className="flows-search-bar-row">
          <div className="flows-search-input-wrap">
            <Search size={16} className="flows-search-icon" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search by IP, port, or protocol..."
              className="flows-search-input"
            />
            {search && (
              <button
                type="button"
                className="flows-input-clear"
                onClick={() => setSearch("")}
                title="Clear search"
              >
                <X size={12} />
              </button>
            )}
          </div>

          <div className="flows-actions-group">
            <button
              className="flows-btn-primary"
              type="button"
              onClick={() => loadFlows({ replace: true, silent: false })}
              disabled={loading}
            >
              <Filter size={14} />
              <span>Apply Filters</span>
            </button>

            {hasActiveFilters && (
              <button
                className="flows-btn-ghost"
                type="button"
                onClick={resetFilters}
                title="Reset all filters"
              >
                <RotateCcw size={13} />
                <span>Reset</span>
              </button>
            )}
          </div>
        </div>

        {/* 4 Clean filter inputs */}
        <div className="flows-filter-grid">
          <div className="flows-control-group">
            <label className="flows-control-label">
              <Layers size={12} className="label-icon" />
              <span>Protocol</span>
            </label>
            <div className="flows-select-wrap">
              <select
                value={protocol}
                onChange={(e) => setProtocol(e.target.value)}
                className="flows-select"
              >
                <option value="all">All Protocols</option>
                <option value="TCP">TCP</option>
                <option value="UDP">UDP</option>
                <option value="OTHER">OTHER (ICMP/Raw)</option>
              </select>
              <ChevronDown size={13} className="flows-select-chevron" />
            </div>
          </div>

          <div className="flows-control-group">
            <label className="flows-control-label">
              <Clock size={12} className="label-icon" />
              <span>Time Window</span>
            </label>
            <div className="flows-select-wrap">
              <select
                value={timeRange}
                onChange={(e) => setTimeRange(e.target.value)}
                className="flows-select"
              >
                <option value="">Any Time</option>
                <option value="15m">Last 15 minutes</option>
                <option value="1h">Last 1 hour</option>
                <option value="6h">Last 6 hours</option>
                <option value="24h">Last 24 hours</option>
                <option value="7d">Last 7 days</option>
              </select>
              <ChevronDown size={13} className="flows-select-chevron" />
            </div>
          </div>

          <div className="flows-control-group">
            <label className="flows-control-label">
              <ArrowUpRight size={12} className="label-icon" />
              <span>Source IP</span>
            </label>
            <div className="flows-input-box">
              <input
                type="text"
                value={sourceIp}
                onChange={(e) => setSourceIp(e.target.value)}
                onKeyDown={(e) =>
                  e.key === "Enter" && loadFlows({ replace: true, silent: false })
                }
                placeholder="e.g. 192.168.1.10"
                className="flows-input monospace"
              />
              {sourceIp && (
                <button
                  type="button"
                  className="flows-field-clear"
                  onClick={() => setSourceIp("")}
                  title="Clear source IP"
                >
                  <X size={11} />
                </button>
              )}
            </div>
          </div>

          <div className="flows-control-group">
            <label className="flows-control-label">
              <ArrowDownRight size={12} className="label-icon" />
              <span>Destination IP</span>
            </label>
            <div className="flows-input-box">
              <input
                type="text"
                value={destinationIp}
                onChange={(e) => setDestinationIp(e.target.value)}
                onKeyDown={(e) =>
                  e.key === "Enter" && loadFlows({ replace: true, silent: false })
                }
                placeholder="e.g. 192.168.1.20"
                className="flows-input monospace"
              />
              {destinationIp && (
                <button
                  type="button"
                  className="flows-field-clear"
                  onClick={() => setDestinationIp("")}
                  title="Clear destination IP"
                >
                  <X size={11} />
                </button>
              )}
            </div>
          </div>
        </div>

        {/* Active Filter Chips */}
        {hasActiveFilters && (
          <div className="flows-active-filters-bar">
            <span className="active-filters-label">Active:</span>
            {protocol !== "all" && (
              <button
                type="button"
                className="flows-chip"
                onClick={() => {
                  setProtocol("all");
                  loadFlows({ overrideParams: { protocol: "all" }, replace: true });
                }}
              >
                protocol: <strong>{protocol}</strong>
                <X size={11} />
              </button>
            )}
            {timeRange && (
              <button
                type="button"
                className="flows-chip"
                onClick={() => {
                  setTimeRange("");
                  loadFlows({ overrideParams: { timeRange: "" }, replace: true });
                }}
              >
                time: <strong>{timeRange}</strong>
                <X size={11} />
              </button>
            )}
            {sourceIp && (
              <button
                type="button"
                className="flows-chip"
                onClick={() => {
                  setSourceIp("");
                  loadFlows({ overrideParams: { sourceIp: "" }, replace: true });
                }}
              >
                src: <strong>{sourceIp}</strong>
                <X size={11} />
              </button>
            )}
            {destinationIp && (
              <button
                type="button"
                className="flows-chip"
                onClick={() => {
                  setDestinationIp("");
                  loadFlows({ overrideParams: { destinationIp: "" }, replace: true });
                }}
              >
                dst: <strong>{destinationIp}</strong>
                <X size={11} />
              </button>
            )}
            {search && (
              <button
                type="button"
                className="flows-chip"
                onClick={() => setSearch("")}
              >
                query: <strong>"{search}"</strong>
                <X size={11} />
              </button>
            )}
            <button
              type="button"
              className="flows-clear-all-link"
              onClick={resetFilters}
            >
              Clear all
            </button>
          </div>
        )}
      </div>

      {error && <div className="module-error">{error}</div>}

      {/* 3. Compact metadata summary strip */}
      <div className="flows-meta-strip">
        <div className="flows-meta-left">
          <span className="meta-stat">
            Showing <strong>{filtered.length}</strong> {filtered.length === 1 ? "flow" : "flows"}
            {filtered.length !== flows.length && ` (of ${flows.length})`}
          </span>
          <span>·</span>
          <span className="meta-stat">
            Volume: <strong>{formatBytes(stats.totalBytes)}</strong>
          </span>
          <span>·</span>
          <span className="meta-stat">
            Packets: <strong>{stats.totalPackets.toLocaleString()}</strong>
          </span>
          <span>·</span>
          <span className="meta-stat">
            Endpoints: <strong>{stats.uniqueEndpoints}</strong>
          </span>
        </div>

        <div className="flows-meta-right">
          {newCountToast !== null && (
            <span className="stream-badge-toast">
              +{newCountToast} new {newCountToast === 1 ? "flow" : "flows"}
            </span>
          )}
          {lastUpdated && (
            <span className="last-sync-text">Synced {lastUpdated}</span>
          )}
        </div>
      </div>

      {/* 4. Professional, high-legibility table */}
      <div className="glass-panel flows-table-card">
        <div className="flows-table-scroll">
          <table className="flows-modern-table">
            <thead>
              <tr>
                <th>Source Endpoint</th>
                <th>Destination Endpoint</th>
                <th>Protocol</th>
                <th>Packets</th>
                <th>Bytes</th>
                <th>Duration</th>
                <th>Timestamp</th>
              </tr>
            </thead>
            <tbody>
              {loading && !hasEverLoaded && flows.length === 0 ? (
                <tr>
                  <td colSpan={7}>
                    <div className="flows-loading-state">
                      <div className="simple-spinner"></div>
                      <span>Connecting to flow stream...</span>
                    </div>
                  </td>
                </tr>
              ) : filtered.length ? (
                filtered.map((flow) => {
                  const isNewlyAdded = recentlyAddedIds.has(flow.id);
                  return (
                    <tr
                      key={flow.id}
                      className={isNewlyAdded ? "new-flow-row" : ""}
                    >
                      <td>
                        <div className="ip-cell">
                          <span
                            className="ip-clickable"
                            title="Filter by source IP"
                            onClick={() => setQuickFilter("src", flow.src_ip)}
                          >
                            {flow.src_ip}
                          </span>
                          {flow.src_port != null && (
                            <span className="port-badge">:{flow.src_port}</span>
                          )}
                        </div>
                      </td>
                      <td>
                        <div className="ip-cell">
                          <span
                            className="ip-clickable"
                            title="Filter by destination IP"
                            onClick={() => setQuickFilter("dst", flow.dst_ip)}
                          >
                            {flow.dst_ip}
                          </span>
                          {flow.dst_port != null && (
                            <span className="port-badge">:{flow.dst_port}</span>
                          )}
                        </div>
                      </td>
                      <td>
                        <span
                          className={`protocol-badge ${getProtocolClass(flow.protocol)}`}
                          title={`Filter by ${flow.protocol}`}
                          onClick={() => setQuickFilter("protocol", flow.protocol)}
                        >
                          {flow.protocol}
                        </span>
                      </td>
                      <td className="metric-cell">
                        {flow.packets.toLocaleString()}
                      </td>
                      <td className="metric-cell">
                        <span className="bytes-badge">
                          {formatBytes(flow.bytes)}
                        </span>
                      </td>
                      <td>
                        <span className="duration-tag">
                          {flow.duration.toFixed(2)}s
                        </span>
                      </td>
                      <td className="timestamp-cell">
                        {new Date(flow.timestamp).toLocaleString()}
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan={7}>
                    <div className="flows-empty-state">
                      <Database size={24} />
                      <div className="empty-title">No network flows found</div>
                      <p className="empty-desc">
                        {hasActiveFilters
                          ? "No flow records match your current filters."
                          : "No network flow telemetry has been recorded yet."}
                      </p>
                      {hasActiveFilters && (
                        <button
                          type="button"
                          className="flows-btn-ghost"
                          onClick={resetFilters}
                        >
                          <RotateCcw size={13} />
                          <span>Reset Filters</span>
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

export default Flows;
