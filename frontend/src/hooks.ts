import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { api } from "./api";

const POLL_MS = 2000;

/** Scan list. Polls every 2 s while a scan is running; when it finishes, devices and events are refreshed. */
export function useScans(limit = 50) {
  const queryClient = useQueryClient();
  const scans = useQuery({
    queryKey: ["scans", limit],
    queryFn: () => api.scans(limit),
    refetchInterval: (query) =>
      query.state.data?.some((s) => s.status === "running" || s.status === "queued") ? POLL_MS : false,
  });

  const running = scans.data?.some((s) => s.status === "running" || s.status === "queued") ?? false;
  const wasRunning = useRef(running);
  useEffect(() => {
    if (wasRunning.current && !running) {
      queryClient.invalidateQueries({ queryKey: ["scans"] });
      queryClient.invalidateQueries({ queryKey: ["devices"] });
      queryClient.invalidateQueries({ queryKey: ["device"] });
      queryClient.invalidateQueries({ queryKey: ["events"] });
    }
    wasRunning.current = running;
  }, [running, queryClient]);

  return { ...scans, running };
}
