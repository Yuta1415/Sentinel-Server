import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { api, type UserOut } from "../api";
import { buttonClass, Empty, ErrorBox, formatDate, Indicator, inputClass, Loading, PageHeader, Panel } from "../components/ui";
import { MIN_PASSWORD } from "./Settings";

const USERNAME = /^[A-Za-z0-9._-]{3,50}$/;

function AddPersonForm() {
  const queryClient = useQueryClient();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [admin, setAdmin] = useState(false);
  const [tried, setTried] = useState(false);
  const add = useMutation({
    mutationFn: () => api.addUser(username.trim(), password, admin),
    onSuccess: () => {
      setUsername(""); setPassword(""); setAdmin(false); setTried(false);
      queryClient.invalidateQueries({ queryKey: ["users"] });
    },
  });
  const badName = !USERNAME.test(username.trim());
  const badPassword = password.length < MIN_PASSWORD;

  function submit(event: FormEvent) {
    event.preventDefault();
    setTried(true);
    if (!badName && !badPassword) add.mutate();
  }

  return (
    <form onSubmit={submit} noValidate className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <label htmlFor="new-username" className="mb-1 block text-sm font-medium">Username</label>
          <input id="new-username" autoComplete="off" maxLength={50} className={inputClass} value={username}
                 onChange={(e) => setUsername(e.target.value)} aria-invalid={(tried && badName) || undefined} aria-describedby="new-username-hint" />
          <p id="new-username-hint" className={`mt-1 text-sm ${tried && badName ? "text-red-700" : "text-slate-500"}`}>3 to 50 letters, digits, dots, dashes or underscores.</p>
        </div>
        <div>
          <label htmlFor="new-user-password" className="mb-1 block text-sm font-medium">Starting password</label>
          <input id="new-user-password" type="password" autoComplete="new-password" maxLength={1024} className={inputClass} value={password}
                 onChange={(e) => setPassword(e.target.value)} aria-invalid={(tried && badPassword) || undefined} aria-describedby="new-user-password-hint" />
          <p id="new-user-password-hint" className={`mt-1 text-sm ${tried && badPassword ? "text-red-700" : "text-slate-500"}`}>At least {MIN_PASSWORD} characters. They can change it in Settings.</p>
        </div>
      </div>
      <label className="flex items-start gap-2 text-sm">
        <input type="checkbox" className="mt-0.5 size-4 accent-brand-600" checked={admin} onChange={(e) => setAdmin(e.target.checked)} />
        <span><span className="font-medium">Admin</span>: can scan the network, see devices and sites visited, and manage family accounts. Leave this off for children and guests.</span>
      </label>
      <button type="submit" className={buttonClass.primary} disabled={add.isPending}>{add.isPending ? "Adding…" : "Add person"}</button>
      <div aria-live="polite">
        {add.isSuccess && <p role="status" className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-sm text-emerald-900">Added {add.data.username}. They can sign in now.</p>}
      </div>
      {add.isError && <ErrorBox error={add.error} />}
    </form>
  );
}

function ResetPassword({ user, onDone }: { user: UserOut; onDone: () => void }) {
  const [password, setPassword] = useState("");
  const reset = useMutation({ mutationFn: () => api.resetPassword(user.id, password) });
  const id = `reset-${user.id}`;
  if (reset.isSuccess) {
    return (
      <div role="status" className="mt-3 flex flex-wrap items-center gap-3 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-sm text-emerald-900">
        New password set for {user.username}. They were signed out everywhere.
        <button type="button" className="font-medium underline" onClick={onDone}>Close</button>
      </div>
    );
  }
  return (
    <form className="mt-3 flex flex-wrap items-end gap-3" noValidate
          onSubmit={(e) => { e.preventDefault(); if (password.length >= MIN_PASSWORD) reset.mutate(); }}>
      <div className="min-w-0 flex-1">
        <label htmlFor={id} className="mb-1 block text-sm font-medium">New password for {user.username}</label>
        <input id={id} type="password" autoComplete="new-password" maxLength={1024} className={inputClass} autoFocus
               value={password} onChange={(e) => setPassword(e.target.value)} aria-describedby={`${id}-hint`} />
        <p id={`${id}-hint`} className="mt-1 text-sm text-slate-500">At least {MIN_PASSWORD} characters.</p>
      </div>
      <div className="flex gap-2 pb-6">
        <button type="submit" className={buttonClass.primary} disabled={reset.isPending || password.length < MIN_PASSWORD}>
          {reset.isPending ? "Saving…" : "Set password"}
        </button>
        <button type="button" className={buttonClass.secondary} onClick={onDone}>Cancel</button>
      </div>
      {reset.isError && <div className="w-full"><ErrorBox error={reset.error} /></div>}
    </form>
  );
}

function PersonRow({ user, isMe }: { user: UserOut; isMe: boolean }) {
  const queryClient = useQueryClient();
  const [resetting, setResetting] = useState(false);
  const update = useMutation({
    mutationFn: (changes: { is_active?: boolean; is_admin?: boolean }) => api.updateUser(user.id, changes),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["users"] }),
  });

  function toggleActive() {
    if (user.is_active && !window.confirm(`Disable ${user.username}? They are signed out now and cannot sign in until you enable the account again.`)) return;
    update.mutate({ is_active: !user.is_active });
  }

  return (
    <li className="py-4">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <div className="min-w-0 flex-1">
          <p className="font-medium text-ink">
            <span className="break-words">{user.username}</span>
            {isMe && <span className="ml-2 text-sm font-normal text-slate-500">(you)</span>}
          </p>
          <p className="text-sm text-slate-600">{user.is_admin ? "Admin" : "Family member"}, added {formatDate(user.created_at)}</p>
        </div>
        <span className="shrink-0">{user.is_active ? <Indicator led="on">Can sign in</Indicator> : <Indicator led="off">Disabled</Indicator>}</span>
        {!isMe && (
          <div className="flex flex-wrap gap-2">
            <button type="button" className={buttonClass.secondary} onClick={() => setResetting(true)} disabled={resetting}>Reset password</button>
            <button type="button" className={buttonClass.secondary} disabled={update.isPending}
                    onClick={() => update.mutate({ is_admin: !user.is_admin })}>
              {user.is_admin ? "Remove admin" : "Make admin"}
            </button>
            <button type="button" className={buttonClass.secondary} disabled={update.isPending} onClick={toggleActive}>
              {user.is_active ? "Disable" : "Enable"}
            </button>
          </div>
        )}
      </div>
      {resetting && <ResetPassword user={user} onDone={() => setResetting(false)} />}
      {update.isError && <div className="mt-3"><ErrorBox error={update.error} /></div>}
    </li>
  );
}

export default function Family({ myName }: { myName: string }) {
  const users = useQuery({ queryKey: ["users"], queryFn: api.users });
  return (
    <>
      <PageHeader title="Family" description="Everyone who can sign in to this server. Family members see their own home page; only admins see the network, devices, services and settings." />
      <div className="space-y-6">
        <Panel id="people-heading" title="People">
          {users.isPending ? <Loading what="accounts" />
            : users.isError ? <ErrorBox error={users.error} onRetry={() => users.refetch()} />
            : users.data.length === 0 ? <Empty>No accounts yet.</Empty>
            : <ul className="divide-y divide-line">{users.data.map((u) => <PersonRow key={u.id} user={u} isMe={u.username === myName} />)}</ul>}
        </Panel>
        <Panel id="add-person-heading" title="Add a person"><AddPersonForm /></Panel>
      </div>
    </>
  );
}
