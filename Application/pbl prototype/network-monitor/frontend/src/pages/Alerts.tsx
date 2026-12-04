import { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, RefreshCw, ShieldCheck } from 'lucide-react';
import api from '../utils/api';
import './ModulePages.css';

type Alert = {
  id: number;
  attack_type: string;
  source_ip: string;
  target_ip: string;
  risk_score: number;
  decision: string;
  decision_reason: string;
  protocol: string;
  timestamp: string;
};

const Alerts = () => {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadAlerts = async () => {
    setLoading(true);
    setError('');
    try {
      const response = await api.get('/security/alerts');
      setAlerts(response.data.alerts ?? []);
    } catch {
      setError('Unable to load threat alerts.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAlerts();
  }, []);

  const stats = useMemo(() => {
    const highRisk = alerts.filter((a) => a.risk_score >= 0.7).length;
    return { highRisk };
  }, [alerts]);

  const getProtocolClass = (prot: string) => {
    const p = (prot || '').toUpperCase();
    if (p === 'TCP') return 'safe';
    if (p === 'UDP') return 'running';
    return 'suspicious';
  };

  return (
    <div className="module-page alerts-page">
      <div className="module-header glass-panel">
        <div>
          <h2>Threat Alerts</h2>
          <p>AI-detected malicious activity and anomaly events derived from flow telemetry.</p>
        </div>
        <button
          className="module-btn"
          type="button"
          onClick={loadAlerts}
          disabled={loading}
          title="Refresh threat alerts"
        >
          <RefreshCw size={14} className={loading ? "loading-spinner-simple" : ""} />
          <span>Refresh</span>
        </button>
      </div>

      {error && <div className="module-error">{error}</div>}

      {/* Metadata summary strip */}
      <div className="module-meta-strip">
        <div className="module-meta-left">
          <span className="module-meta-stat">
            Showing <strong>{alerts.length}</strong> threat {alerts.length === 1 ? 'alert' : 'alerts'}
          </span>
          {alerts.length > 0 && (
            <>
              <span>·</span>
              <span className="module-meta-stat">
                <strong>{stats.highRisk}</strong> high severity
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
                <th>Attack Type</th>
                <th>Source Device</th>
                <th>Target Device</th>
                <th>Risk Score</th>
                <th>Decision</th>
                <th>Affected Protocol</th>
                <th>Timestamp</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={7}>
                    <div className="table-loading">
                      <div className="loading-spinner-simple"></div>
                      <span>Loading threat alerts...</span>
                    </div>
                  </td>
                </tr>
              ) : alerts.length ? (
                alerts.map((alert) => (
                  <tr key={alert.id}>
                    <td>
                      <span className="alert-badge">
                        <AlertTriangle size={13} />
                        <span>{alert.attack_type}</span>
                      </span>
                    </td>
                    <td className="mono-cell">{alert.source_ip}</td>
                    <td className="mono-cell">{alert.target_ip}</td>
                    <td className="num-cell">
                      <span style={{ fontWeight: 600, color: alert.risk_score >= 0.7 ? '#f87171' : '#cbd5e1' }}>
                        {(alert.risk_score * 100).toFixed(0)}
                      </span>
                    </td>
                    <td title={alert.decision_reason}>
                      <span className={`status-pill-inline ${alert.decision.toLowerCase()}`}>
                        {alert.decision}
                      </span>
                    </td>
                    <td>
                      <span className={`status-pill-inline ${getProtocolClass(alert.protocol)}`}>
                        {alert.protocol}
                      </span>
                    </td>
                    <td className="time-cell">
                      {new Date(alert.timestamp).toLocaleString()}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7} className="empty-state">
                    <ShieldCheck size={24} style={{ marginBottom: 6, color: '#34d399', opacity: 0.8 }} />
                    <div>No threat alerts detected. All traffic appears clean.</div>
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

export default Alerts;
