import { useEffect, useState } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import api from '../utils/api';
import './ModulePages.css';

type Alert = {
  id: number;
  attack_type: string;
  source_ip: string;
  target_ip: string;
  risk_score: number;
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

  return (
    <div className="module-page">
      <div className="module-header glass-panel">
        <div>
          <h2>Threat Alerts</h2>
          <p>AI-detected malicious activity derived from analyzed flow logs.</p>
        </div>
        <button className="module-btn" type="button" onClick={loadAlerts}>
          <RefreshCw size={16} />
          Refresh
        </button>
      </div>

      {error && <div className="module-error">{error}</div>}

      <div className="glass-panel module-table-wrap">
        <table className="module-table">
          <thead>
            <tr>
              <th>Attack Type</th>
              <th>Source Device</th>
              <th>Target Device</th>
              <th>Risk Score</th>
              <th>Affected Protocol</th>
              <th>Timestamp</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={6} className="empty-state">Loading alerts...</td></tr>
            ) : alerts.length ? (
              alerts.map(alert => (
                <tr key={alert.id}>
                  <td>
                    <span className="alert-badge"><AlertTriangle size={14} /> {alert.attack_type}</span>
                  </td>
                  <td>{alert.source_ip}</td>
                  <td>{alert.target_ip}</td>
                  <td>{alert.risk_score.toFixed(2)}</td>
                  <td>{alert.protocol}</td>
                  <td>{new Date(alert.timestamp).toLocaleString()}</td>
                </tr>
              ))
            ) : (
              <tr><td colSpan={6} className="empty-state">No alerts available.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};

export default Alerts;
