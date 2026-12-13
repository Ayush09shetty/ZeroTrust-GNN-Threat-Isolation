import { useState, useEffect } from 'react';
import { Copy, RefreshCw, Key, Check, Eye, EyeOff, ShieldAlert } from 'lucide-react';
import api from '../utils/api';
import './SecuritySettings.css';

const SecuritySettings = () => {
  const [apiKey, setApiKey] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [copied, setCopied] = useState(false);
  const [showKey, setShowKey] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);
  const [autoIsolation, setAutoIsolation] = useState(false);
  const [policyLoading, setPolicyLoading] = useState(true);
  const [policySaving, setPolicySaving] = useState(false);

  useEffect(() => {
    fetchCurrentKey();
    fetchPolicySettings();
  }, []);

  const fetchCurrentKey = async () => {
    try {
      setLoading(true);
      const response = await api.get('/security/api-key/');
      setApiKey(response.data.api_key);
    } catch (err) {
      console.error('Failed to fetch API key', err);
    } finally {
      setLoading(false);
    }
  };

  const fetchPolicySettings = async () => {
    try {
      const response = await api.get('/security/policy-settings/');
      setAutoIsolation(Boolean(response.data.auto_isolation_enabled));
    } catch (err) {
      console.error('Failed to fetch security policy settings', err);
    } finally {
      setPolicyLoading(false);
    }
  };

  const toggleAutoIsolation = async () => {
    const nextValue = !autoIsolation;
    try {
      setPolicySaving(true);
      const response = await api.patch('/security/policy-settings/', {
        auto_isolation_enabled: nextValue,
      });
      setAutoIsolation(Boolean(response.data.auto_isolation_enabled));
    } catch (err) {
      console.error('Failed to update automatic isolation setting', err);
    } finally {
      setPolicySaving(false);
    }
  };

  const generateKey = async () => {
    try {
      setActionLoading(true);
      const response = await api.post('/security/generate-api-key/');
      setApiKey(response.data.api_key);
    } catch (err) {
      console.error('Failed to generate API key', err);
    } finally {
      setActionLoading(false);
    }
  };

  const regenerateKey = async () => {
    if (!window.confirm("Are you sure? Regenerating the key will disconnect any agents currently using the old key.")) {
      return;
    }
    try {
      setActionLoading(true);
      const response = await api.post('/security/regenerate-api-key/');
      setApiKey(response.data.api_key);
    } catch (err) {
      console.error('Failed to regenerate API key', err);
    } finally {
      setActionLoading(false);
    }
  };

  const copyToClipboard = () => {
    if (apiKey) {
      navigator.clipboard.writeText(apiKey);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  return (
    <div className="security-container">
      <div className="security-header">
        <h1 className="glow-text-cyan">Security Settings</h1>
        <p>Manage authentication credentials for your network agents.</p>
      </div>

      <div className="glass-card security-card">
        <div className="card-header">
          <div className="icon-wrapper">
            <Key size={24} className="accent-cyan" />
          </div>
          <div>
            <h2>Agent API Key</h2>
            <p className="card-subtitle">Used by the network agent to authenticate with this dashboard backend.</p>
          </div>
        </div>

        <div className="api-key-section">
          {loading ? (
            <div className="loading-state">Loading key state...</div>
          ) : apiKey ? (
            <div className="active-key-view">
              <div className="key-display-box">
                <code className="api-key-text">{showKey ? apiKey : '*'.repeat(apiKey.length)}</code>
                <button 
                  className="copy-btn" 
                  onClick={() => setShowKey(!showKey)}
                  title={showKey ? "Hide API Key" : "Show API Key"}
                  style={{ marginRight: '8px' }}
                >
                  {showKey ? <EyeOff size={18} /> : <Eye size={18} />}
                </button>
                <button 
                  className={`copy-btn ${copied ? 'copied' : ''}`} 
                  onClick={copyToClipboard}
                  title="Copy API Key"
                >
                  {copied ? <Check size={18} /> : <Copy size={18} />}
                </button>
              </div>
              <div className="action-buttons">
                <button 
                  className="btn btn-warning" 
                  onClick={regenerateKey}
                  disabled={actionLoading}
                >
                  <RefreshCw size={18} className={actionLoading ? "spin" : ""} />
                  Regenerate Key
                </button>
              </div>
              <div className="warning-text">
                <strong>Warning:</strong> Keep this key secure. Anyone with this key can send monitoring data to your dashboard.
              </div>
            </div>
          ) : (
            <div className="empty-key-view">
              <p>No active API key found. Generate one to connect your agents.</p>
              <button 
                className="btn btn-primary" 
                onClick={generateKey}
                disabled={actionLoading}
              >
                <Key size={18} />
                Generate API Key
              </button>
            </div>
          )}
        </div>
      </div>

      <div className="glass-card security-card policy-card">
        <div className="card-header">
          <div className="icon-wrapper warning-icon">
            <ShieldAlert size={24} />
          </div>
          <div>
            <h2>Zero Trust Response</h2>
            <p className="card-subtitle">Control whether high-risk policy decisions create device isolation commands automatically.</p>
          </div>
        </div>
        <div className="policy-toggle-row">
          <div>
            <strong>Automatic device isolation</strong>
            <p className="card-subtitle">
              {autoIsolation ? 'Enabled: high-risk detections can queue isolation commands.' : 'Disabled: detections are recorded for review only.'}
            </p>
          </div>
          <button
            type="button"
            className={`policy-toggle ${autoIsolation ? 'enabled' : ''}`}
            onClick={toggleAutoIsolation}
            disabled={policyLoading || policySaving}
            aria-pressed={autoIsolation}
            title={autoIsolation ? 'Disable automatic isolation' : 'Enable automatic isolation'}
          >
            <span className="policy-toggle-thumb" />
            <span>{autoIsolation ? 'On' : 'Off'}</span>
          </button>
        </div>
      </div>
    </div>
  );
};

export default SecuritySettings;
