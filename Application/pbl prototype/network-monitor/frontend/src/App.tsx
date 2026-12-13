import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import Layout from './components/Layout';
import Dashboard from './pages/Dashboard.tsx';
import NetworkGraph from './pages/NetworkGraph';
import Login from './pages/Login';
import Signup from './pages/Signup';
import PrivateRoute from './components/PrivateRoute';
import SecuritySettings from './pages/SecuritySettings';
import Devices from './pages/Devices';
import Flows from './pages/Flows';
import Alerts from './pages/Alerts';
import Isolation from './pages/Isolation';
import AgentStatus from './pages/AgentStatus';

function App() {
  return (
    <Router>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="/signup" element={<Signup />} />
        
        <Route element={<PrivateRoute />}>
          <Route path="/" element={<Layout />}>
            <Route index element={<Dashboard />} />
            <Route path="network/devices" element={<Devices />} />
            <Route path="network/flows" element={<Flows />} />
            <Route path="security/alerts" element={<Alerts />} />
            <Route path="security/isolation" element={<Isolation />} />
            <Route path="system/agent" element={<AgentStatus />} />
            <Route path="graph" element={<NetworkGraph />} />
            <Route path="settings" element={<SecuritySettings />} />
          </Route>
        </Route>
        
        {/* Fallback route */}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Router>
  );
}

export default App;
