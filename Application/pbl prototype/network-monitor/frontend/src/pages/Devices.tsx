import { useEffect, useMemo, useState } from "react";
import { Eye, Search, RefreshCw, X, Monitor } from "lucide-react";
import api from "../utils/api";
import "./ModulePages.css";

type Device = {
  id: number;
  name: string;
  ip: string;
  mac: string;
  vendor: string;
  risk_score: number;
  status: string;
  last_seen: string;
};

const Devices = () => {
  const [devices, setDevices] = useState<Device[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState("");
  const [error, setError] = useState("");
  const [selectedDevice, setSelectedDevice] = useState<Device | null>(null);

  const loadDevices = async () => {
    setLoading(true);
    setError("");
    try {
      const response = await api.get("/devices");
      setDevices(response.data.devices ?? []);
    } catch {
      setError("Unable to load devices.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDevices();
  }, []);

  const filtered = useMemo(() => {
    const search = query.toLowerCase();
    if (!search) return devices;
    return devices.filter((device) =>
      [
        device.name,
        device.ip,
        device.mac,
        device.vendor,
        device.status,
      ].some((value) =>
        String(value ?? "")
          .toLowerCase()
          .includes(search),
      ),
    );
  }, [devices, query]);

  const stats = useMemo(() => {
    const safeCount = devices.filter((d) => (d.status || "").toLowerCase() === "safe").length;
    const suspiciousCount = devices.filter((d) => (d.status || "").toLowerCase() === "suspicious").length;
    return { safeCount, suspiciousCount };
  }, [devices]);

  return (
    <div className="module-page">
      <div className="module-header glass-panel">
        <div>
          <h2>Devices</h2>
          <p>Discovered network endpoints with risk scoring and posture tracking.</p>
        </div>
        <div className="module-actions">
          <div className="search-box">
            <Search size={15} />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search devices..."
            />
            {query && (
              <button
                type="button"
                className="flows-field-clear"
                onClick={() => setQuery("")}
                title="Clear query"
              >
                <X size={11} />
              </button>
            )}
          </div>
          <button
            className="module-btn"
            type="button"
            onClick={loadDevices}
            disabled={loading}
            title="Refresh devices list"
          >
            <RefreshCw size={14} className={loading ? "loading-spinner-simple" : ""} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {error && <div className="module-error">{error}</div>}

      {/* Metadata summary strip */}
      <div className="module-meta-strip">
        <div className="module-meta-left">
          <span className="module-meta-stat">
            Showing <strong>{filtered.length}</strong> of <strong>{devices.length}</strong> devices
          </span>
          <span>·</span>
          <span className="module-meta-stat">
            <strong>{stats.safeCount}</strong> safe
          </span>
          <span>·</span>
          <span className="module-meta-stat">
            <strong>{stats.suspiciousCount}</strong> flagged
          </span>
        </div>
      </div>

      <div className="glass-panel module-table-wrap">
        <div className="module-table-scroll">
          <table className="module-table">
            <thead>
              <tr>
                <th>Device Name</th>
                <th>IP Address</th>
                <th>MAC Address</th>
                <th>Vendor</th>
                <th>Risk Score</th>
                <th>Status</th>
                <th>Last Seen</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={8}>
                    <div className="table-loading">
                      <div className="loading-spinner-simple"></div>
                      <span>Loading discovered devices...</span>
                    </div>
                  </td>
                </tr>
              ) : filtered.length ? (
                filtered.map((device) => (
                  <tr key={device.id}>
                    <td>
                      <span style={{ fontWeight: 500 }}>
                        {device.name || "Unknown Device"}
                      </span>
                    </td>
                    <td className="mono-cell">{device.ip}</td>
                    <td className="mono-cell">{device.mac || "—"}</td>
                    <td>{device.vendor || "—"}</td>
                    <td className="num-cell">{device.risk_score.toFixed(2)}</td>
                    <td>
                      <span className={`status-pill-inline ${device.status}`}>
                        {device.status}
                      </span>
                    </td>
                    <td className="time-cell">
                      {new Date(device.last_seen).toLocaleString()}
                    </td>
                    <td>
                      <button
                        className="mini-btn"
                        type="button"
                        onClick={() => setSelectedDevice(device)}
                      >
                        <Eye size={13} />
                        <span>Details</span>
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={8} className="empty-state">
                    <Monitor size={22} style={{ marginBottom: 6, opacity: 0.5 }} />
                    <div>
                      {devices.length === 0
                        ? "No devices discovered yet. Ensure the scanner agent is active."
                        : "No matching devices found."}
                    </div>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {selectedDevice && (
        <div className="modal-overlay" onClick={() => setSelectedDevice(null)}>
          <div
            className="device-details-modal"
            onClick={(event) => event.stopPropagation()}
          >
            <div className="modal-header">
              <h3>{selectedDevice.name || "Device Details"}</h3>
              <button
                className="close-btn"
                type="button"
                aria-label="Close details"
                onClick={() => setSelectedDevice(null)}
              >
                <X size={16} />
              </button>
            </div>
            <div className="device-details-grid">
              <span>IP address</span>
              <strong className="mono-cell">{selectedDevice.ip}</strong>
              <span>MAC address</span>
              <strong className="mono-cell">{selectedDevice.mac || "—"}</strong>
              <span>Vendor</span>
              <strong>{selectedDevice.vendor || "—"}</strong>
              <span>Risk score</span>
              <strong className="num-cell">{selectedDevice.risk_score.toFixed(2)}</strong>
              <span>Status</span>
              <div>
                <span className={`status-pill-inline ${selectedDevice.status}`}>
                  {selectedDevice.status}
                </span>
              </div>
              <span>Last seen</span>
              <span className="time-cell">
                {new Date(selectedDevice.last_seen).toLocaleString()}
              </span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default Devices;
