import { Navigate, Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import { Spinner } from "./components/ui";
import { useAuth } from "./context";
import Login from "./pages/Login";
import Register from "./pages/Register";
import Overview from "./pages/Overview";
import Activity from "./pages/Activity";
import Detection from "./pages/Detection";
import Risk from "./pages/Risk";
import Devices from "./pages/Devices";
import Locations from "./pages/Locations";
import Alerts from "./pages/Alerts";
import ML from "./pages/ML";
import Evaluation from "./pages/Evaluation";
import SettingsPage from "./pages/Settings";
import Lab from "./pages/Lab";

function Protected({ admin, children }: { admin?: boolean; children: JSX.Element }) {
  const { user, loading } = useAuth();
  if (loading) return <Spinner label="Checking your session" />;
  if (!user) return <Navigate to="/login" replace />;
  if (admin && user.role !== "admin") return <Navigate to="/activity" replace />;
  return children;
}

export default function App() {
  const { user } = useAuth();
  const home = user?.role === "admin" ? <Overview /> : <Navigate to="/activity" replace />;
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/register" element={<Register />} />
      <Route element={<Protected><Layout /></Protected>}>
        <Route index element={home} />
        <Route path="activity" element={<Activity />} />
        <Route path="devices" element={<Devices />} />
        <Route path="detection" element={<Protected admin><Detection /></Protected>} />
        <Route path="alerts" element={<Protected admin><Alerts /></Protected>} />
        <Route path="risk" element={<Protected admin><Risk /></Protected>} />
        <Route path="locations" element={<Protected admin><Locations /></Protected>} />
        <Route path="ml" element={<Protected admin><ML /></Protected>} />
        <Route path="evaluation" element={<Protected admin><Evaluation /></Protected>} />
        <Route path="lab" element={<Protected admin><Lab /></Protected>} />
        <Route path="settings" element={<Protected admin><SettingsPage /></Protected>} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
