import { useEffect, useState } from 'react';
import { Activity, RefreshCw } from 'lucide-react';
import api from '../utils/api';
import './ModulePages.css';

type AgentStatus = {
  agent_status: string;
  backend_connection: string;
  monitoring_interface: string;
  devices_detected: number;
  flows_sent: number;
  last_heartbeat: string | null;
};

const titleCase = (value: string) =>
  value
    .replace(/_/g, ' ')
    .split(' ')
    .filter(Boolean)
    .map(part => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase())
    .join(' ');

const AgentStatusPage = () => {
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadStatus = async () => {
    setLoading(true);
    setError('');
    try {
      const response = await api.get('/agent/status');
      setStatus(response.data);
    } catch {
      setError('Unable to load agent status.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadStatus();
    const interval = window.setInterval(loadStatus, 10000);
    return () => window.clearInterval(interval);
  }, []);

  const rows = [
    ['Agent Status', status?.agent_status ? titleCase(status.agent_status) : '—'],
    ['Backend Connection', status?.backend_connection ? titleCase(status.backend_connection) : '—'],
    ['Monitoring Interface', status?.monitoring_interface ? titleCase(status.monitoring_interface) : '—'],
    ['Devices Detected', status?.devices_detected?.toString() ?? '—'],
    ['Flows Sent', status?.flows_sent?.toString() ?? '—'],
    ['Last Heartbeat', status?.last_heartbeat ? new Date(status.last_heartbeat).toLocaleString() : '—'],
  ];

  return (
    <div className="module-page">
      <div className="module-header glass-panel">
        <div>
          <h2>Agent Status</h2>
          <p>Monitoring health and ingestion telemetry for the network agent.</p>
        </div>
        <button className="module-btn" type="button" onClick={loadStatus}>
          <RefreshCw size={16} />
          Refresh
        </button>
      </div>

      {error && <div className="module-error">{error}</div>}

      <div className="status-grid">
        {rows.map(([label, value]) => (
          <div className="glass-card status-card" key={label}>
            <div className="status-card-label">
              <Activity size={16} />
              <span>{label}</span>
            </div>
            <div className="status-card-value">{loading ? 'Loading...' : value}</div>
          </div>
        ))}
      </div>
    </div>
  );
};

export default AgentStatusPage;
