import { useEffect, useState } from 'react';
import { Eye, Search, RefreshCw } from 'lucide-react';
import api from '../utils/api';
import './ModulePages.css';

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
  const [query, setQuery] = useState('');
  const [error, setError] = useState('');

  const loadDevices = async () => {
    setLoading(true);
    setError('');
    try {
      const response = await api.get('/devices');
      setDevices(response.data.devices ?? []);
    } catch (err) {
      setError('Unable to load devices.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDevices();
  }, []);

  const filtered = devices.filter(device => {
    const search = query.toLowerCase();
    return [device.name, device.ip, device.mac, device.vendor, device.status].some(value =>
      String(value ?? '').toLowerCase().includes(search)
    );
  });

  const emptyMessage = devices.length === 0
    ? 'No devices have been discovered yet. Start the agent scan and make sure it is authenticated.'
    : 'No matching devices found.';

  return (
    <div className="module-page">
      <div className="module-header glass-panel">
        <div>
          <h2>Devices</h2>
          <p>Discovered network devices with risk scoring and status tracking.</p>
        </div>
        <div className="module-actions">
          <div className="search-box">
            <Search size={16} />
            <input value={query} onChange={e => setQuery(e.target.value)} placeholder="Search devices" />
          </div>
          <button className="module-btn" type="button" onClick={loadDevices}>
            <RefreshCw size={16} />
            Refresh
          </button>
        </div>
      </div>

      {error && <div className="module-error">{error}</div>}

      <div className="glass-panel module-table-wrap">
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
              <tr><td colSpan={8} className="empty-state">Loading devices...</td></tr>
            ) : filtered.length ? (
              filtered.map(device => (
                <tr key={device.id}>
                  <td>{device.name || 'Unknown Device'}</td>
                  <td>{device.ip}</td>
                  <td>{device.mac || '—'}</td>
                  <td>{device.vendor || '—'}</td>
                  <td>{device.risk_score.toFixed(2)}</td>
                  <td>
                    <span className={`status-pill-inline ${device.status}`}>{device.status}</span>
                  </td>
                  <td>{new Date(device.last_seen).toLocaleString()}</td>
                  <td>
                    <button className="mini-btn" type="button">
                      <Eye size={14} />
                      View Details
                    </button>
                  </td>
                </tr>
              ))
            ) : (
              <tr><td colSpan={8} className="empty-state">{emptyMessage}</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};

export default Devices;
