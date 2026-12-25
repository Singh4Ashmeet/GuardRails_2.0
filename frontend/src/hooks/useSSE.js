import { useEffect, useRef, useState } from "react";

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "";
const API_KEY = localStorage.getItem("guardaxis.apiKey") || import.meta.env.VITE_GUARDAXIS_API_KEY || "guardaxis-dev-key";

export function useSSE(path, onEvent, enabled = true) {
  const [status, setStatus] = useState("connecting");
  const retryRef = useRef(1000);
  const onEventRef = useRef(onEvent);

  useEffect(() => {
    onEventRef.current = onEvent;
  }, [onEvent]);

  useEffect(() => {
    let cancelled = false;
    let controller;
    let reconnectTimer;
    const sessionToken = localStorage.getItem("guardaxis.sessionToken") || localStorage.getItem("session_token") || "";

    if (!enabled || !sessionToken) {
      setStatus("idle");
      return undefined;
    }

    async function connect() {
      controller = new AbortController();
      setStatus("connecting");
      try {
        const response = await fetch(`${API_BASE_URL}${path}`, {
          headers: {
            "x-api-key": API_KEY,
            "x-session-token": sessionToken,
            Authorization: `Bearer ${sessionToken}`
          },
          signal: controller.signal
        });
        if (!response.ok || !response.body) {
          throw new Error(`SSE failed: ${response.status}`);
        }
        setStatus("connected");
        retryRef.current = 1000;
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        while (!cancelled) {
          const { value, done } = await reader.read();
          if (done) {
            break;
          }
          buffer += decoder.decode(value, { stream: true });
          const messages = buffer.split("\n\n");
          buffer = messages.pop() || "";
          messages.forEach((message) => {
            const line = message
              .split("\n")
              .find((segment) => segment.startsWith("data:"));
            if (!line) {
              return;
            }
            try {
            const event = JSON.parse(line.replace(/^data:\s*/, ""));
              onEventRef.current?.(event);
            } catch (parseError) {
              console.error(parseError);
            }
          });
        }
      } catch {
        if (cancelled) {
          return;
        }
        setStatus("reconnecting");
        reconnectTimer = window.setTimeout(connect, retryRef.current);
        retryRef.current = Math.min(retryRef.current * 2, 15000);
      }
    }

    connect();
    return () => {
      cancelled = true;
      controller?.abort();
      window.clearTimeout(reconnectTimer);
    };
  }, [enabled, path]);

  return { status };
}
