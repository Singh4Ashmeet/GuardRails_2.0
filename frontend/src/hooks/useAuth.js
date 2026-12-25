import { useEffect, useState } from "react";
import { useDispatch } from "react-redux";

import { apiRequest, clearSessionToken, getSessionToken, login as apiLogin } from "../services/api";
import { setCurrentUser } from "../store/reduxSlices";

export function useAuth() {
  const dispatch = useDispatch();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [user, setUser] = useState(null);

  async function refreshUser() {
    if (!getSessionToken()) {
      setUser(null);
      dispatch(setCurrentUser(null));
      setError("");
      setLoading(false);
      return;
    }
    try {
      const payload = await apiRequest("/auth/me");
      setUser(payload);
      dispatch(setCurrentUser(payload));
      setError("");
    } catch (requestError) {
      setUser(null);
      dispatch(setCurrentUser(null));
      setError(requestError.message);
    } finally {
      setLoading(false);
    }
  }

  async function login(organizationSlug, email, password, displayName) {
    setLoading(true);
    try {
      const { payload } = await apiLogin(organizationSlug, email, password, displayName);
      await refreshUser();
      return payload;
    } catch (requestError) {
      setError(requestError.message);
      throw requestError;
    } finally {
      setLoading(false);
    }
  }

  async function logout() {
    try {
      await apiRequest("/auth/logout", { method: "POST", body: {} });
    } catch (requestError) {
      setError(requestError.message);
    }
    clearSessionToken();
    setUser(null);
    dispatch(setCurrentUser(null));
  }

  useEffect(() => {
    refreshUser();
  }, []);

  return {
    user,
    loading,
    error,
    login,
    logout,
    refreshUser
  };
}
