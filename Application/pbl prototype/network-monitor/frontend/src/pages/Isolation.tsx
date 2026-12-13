import { useCallback, useEffect, useMemo, useState } from 'react';
import { ShieldAlert, ShieldCheck, RefreshCw } from 'lucide-react';
import axios from 'axios';
import api from '../utils/api';
import './ModulePages.css';

type SuspiciousDevice = {
  id: number;
  name: string;
  ip: string;
  mac: string;
  vendor: string;
  risk_score: number;
  status: string;
  last_seen: string;
};

const Isolation = () => {
  const [devices, setDevices] = useState<SuspiciousDevice[]>([]);
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState('');
  const [pendingIp, setPendingIp] = useState('');

  const loadDevices = useCallback(async (silent = false) => {
    if (!silent) {
      setLoading(true);
      setMessage('');
    }
    try {
      const response = await api.get('/security/suspicious-devices');
      setDevices(response.data.devices ?? []);
    } catch {
      setMessage('Unable to load suspicious devices.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDevices();
    const timer = window.setInterval(() => loadDevices(true), 5000);
    return () => window.clearInterval(timer);
  }, [loadDevices]);

  const sendIsolation = async (ip: string, action: 'isolate' | 'release') => {
    setMessage('');
    setPendingIp(ip);
    try {
      const response = await api.post(action === 'isolate' ? '/security/isolate' : '/security/release', { ip, action });
      setMessage(response.data.message ?? `Device ${action} command sent successfully.`);

      if (action === 'isolate') {
        setDevices(currentDevices => currentDevices.map(device => (
          device.ip === ip ? { ...device, status: 'isolated' } : device
        )));
      } else {
        setDevices(currentDevices => currentDevices.map(device => (
          device.ip === ip ? { ...device, status: 'safe' } : device
        )));
      }

      await loadDevices(true);
    } catch (error: unknown) {
      const detail = axios.isAxiosError(error) ? error.response?.data?.detail : undefined;
      setMessage(detail ?? 'Failed to send isolation command.');
    } finally {
      setPendingIp('');
    }
  };

  const stats = useMemo(() => {
    const isolatedCount = devices.filter((d) => (d.status || '').toLowerCase() === 'isolated').length;
    return { isolatedCount };
  }, [devices]);

  return (
    <div className="module-page">
      <div className="module-header glass-panel">
        <div>
          <h2>Isolation Control</h2>
          <p>Enforce network quarantine and zero-trust isolation policies on suspicious endpoints.</p>
        </div>
        <button
          className="module-btn"
          type="button"
          onClick={() => loadDevices()}
          disabled={loading}
          title="Refresh suspicious devices"
        >
          <RefreshCw size={14} className={loading ? "loading-spinner-simple" : ""} />
          <span>Refresh</span>
        </button>
      </div>

      {message && <div className="module-error success">{message}</div>}

      {/* Metadata summary strip */}
      <div className="module-meta-strip">
        <div className="module-meta-left">
          <span className="module-meta-stat">
            Showing <strong>{devices.length}</strong> flagged {devices.length === 1 ? 'device' : 'devices'}
          </span>
          {devices.length > 0 && (
            <>
              <span>·</span>
              <span className="module-meta-stat">
                <strong>{stats.isolatedCount}</strong> currently isolated
              </span>
            </>
          )}
        </div>
      </div>

      <div className="glass-panel module-table-wrap">
        <div className="module-table-scroll">
          <table className="module-table">
            <thead>
              <tr>
                <th>Device Name</th>
                <th>IP Address</th>
                <th>Risk Score</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={5}>
                    <div className="table-loading">
                      <div className="loading-spinner-simple"></div>
                      <span>Checking quarantined endpoints...</span>
                    </div>
                  </td>
                </tr>
              ) : devices.length ? (
                devices.map(device => (
                  <tr key={device.id}>
                    <td>
                      <span style={{ fontWeight: 500 }}>
                        {device.name || 'Unknown Device'}
                      </span>
                    </td>
                    <td className="mono-cell">{device.ip}</td>
                    <td className="num-cell">
                      <span style={{ fontWeight: 600, color: device.risk_score >= 0.7 ? '#f87171' : '#cbd5e1' }}>
                        {device.risk_score.toFixed(2)}
                      </span>
                    </td>
                    <td>
                      <span className={`status-pill-inline ${device.status}`}>
                        {device.status}
                      </span>
                    </td>
                    <td>
                      <div className="row-actions">
                        {device.status === 'isolated' ? (
                          <button
                            className="mini-btn success"
                            type="button"
                            disabled={pendingIp === device.ip}
                            onClick={() => sendIsolation(device.ip, 'release')}
                          >
                            <ShieldCheck size={13} />
                            <span>Release Quarantine</span>
                          </button>
                        ) : (
                          <button
                            className="mini-btn danger"
                            type="button"
                            disabled={pendingIp === device.ip}
                            onClick={() => sendIsolation(device.ip, 'isolate')}
                          >
                            <ShieldAlert size={13} />
                            <span>Isolate Endpoint</span>
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5} className="empty-state">
                    <ShieldCheck size={24} style={{ marginBottom: 6, color: '#34d399', opacity: 0.8 }} />
                    <div>No devices currently require network isolation.</div>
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

export default Isolation;
