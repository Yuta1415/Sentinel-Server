import { PageHeader, Panel } from "../components/ui";

/** Home page for family members (not admins). Network monitoring is admin-only. */
export default function MemberHome({ name }: { name: string }) {
  return (
    <>
      <PageHeader title={`Hi, ${name}`} description="This is your family's home server." />
      <Panel id="member-heading" title="What you can do here">
        <p className="max-w-prose text-slate-700">
          Shared files, movies and music, and phone photo backup are being added to this server. They will appear
          on this page when they are ready.
        </p>
        <p className="mt-3 max-w-prose text-slate-700">
          You can already change your password in <a href="#/settings" className="font-medium text-brand-700 underline underline-offset-2">Settings</a>.
          Forgot it? Ask the person who runs this server to reset it.
        </p>
      </Panel>
    </>
  );
}
