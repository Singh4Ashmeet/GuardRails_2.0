import { useEffect, useState } from "react";

import { apiRequest } from "../services/api";

export function useMetrics(intervalMs = 10000) {
  const [metrics, setMetrics] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    let timerId;

    async function load() {
      try {
        const payload = await apiRequest("/metrics/dashboard");
        if (active) {
          setMetrics(payload);
          setError("");
        }
      } catch (requestError) {
        if (active) {
          setError(requestError.message);
        }
      }
      if (active) {
        timerId = window.setTimeout(load, intervalMs);
      }
    }

    load();
    return () => {
      active = false;
      window.clearTimeout(timerId);
    };
  }, [intervalMs]);

  return { metrics, error };
}
