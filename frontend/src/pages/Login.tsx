import { RouterIcon } from "../components/icons";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { api, ApiError } from "../api";
import { buttonClass, inputClass } from "../components/ui";

export default function Login() {
  const queryClient = useQueryClient();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [missing, setMissing] = useState<{ username?: boolean; password?: boolean }>({});

  const login = useMutation({
    mutationFn: () => api.login(username.trim(), password),
    onSuccess: (data) => {
      setPassword(""); // never keep the password around
      queryClient.setQueryData(["me"], data);
    },
    onError: () => setPassword(""),
  });

  function submit(event: FormEvent) {
    event.preventDefault();
    const problems = { username: !username.trim(), password: !password };
    setMissing(problems);
    if (!problems.username && !problems.password) login.mutate();
  }

  const error = login.error instanceof ApiError ? login.error : null;

  return (
    <main className="flex min-h-screen items-center justify-center px-4">
      <div className="w-full max-w-sm">
        <div className="mb-6 flex flex-col items-center text-center">
          <span className="mb-3 grid size-12 place-items-center rounded-xl bg-night text-brand-200"><RouterIcon className="size-7" /></span>
          <h1 className="text-2xl font-semibold text-ink">Home Network Sentinel</h1>
          <p className="mt-1 text-sm text-slate-600">Sign in to see who is home on your network.</p>
        </div>
        <form onSubmit={submit} noValidate className="space-y-4 rounded-xl border border-line bg-white p-6">
          {login.isError && (
            <p role="alert" className="rounded-md bg-red-50 px-3 py-2 text-sm text-red-800">
              {error ? error.message : "Login failed."}
              {error?.status === 429 && error.retryAfter ? ` (wait ${error.retryAfter} s)` : ""}
            </p>
          )}
          <div>
            <label htmlFor="username" className="mb-1 block text-sm font-medium">Username</label>
            <input id="username" name="username" autoComplete="username" autoFocus maxLength={50}
                   className={inputClass} value={username} onChange={(e) => setUsername(e.target.value)}
                   aria-invalid={missing.username || undefined} aria-describedby={missing.username ? "username-error" : undefined} />
            {missing.username && <p id="username-error" className="mt-1 text-sm text-red-700">Enter your username.</p>}
          </div>
          <div>
            <label htmlFor="password" className="mb-1 block text-sm font-medium">Password</label>
            <input id="password" name="password" type="password" autoComplete="current-password" maxLength={1024}
                   className={inputClass} value={password} onChange={(e) => setPassword(e.target.value)}
                   aria-invalid={missing.password || undefined} aria-describedby={missing.password ? "password-error" : undefined} />
            {missing.password && <p id="password-error" className="mt-1 text-sm text-red-700">Enter your password.</p>}
          </div>
          <button type="submit" className={`${buttonClass.primary} w-full`} disabled={login.isPending}>
            {login.isPending ? "Signing in…" : "Sign in"}
          </button>
        </form>
        <p className="mt-4 text-center text-xs text-slate-500">
          No account? Create one on this PC with <code>python scripts\create_user.py</code>
        </p>
      </div>
    </main>
  );
}
