// Small inline line icons (24px grid, stroke = currentColor). Decorative: always aria-hidden.
import type { ReactNode } from "react";

function Icon({ children, className = "size-5" }: { children: ReactNode; className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round"
         strokeLinejoin="round" className={className} aria-hidden="true">
      {children}
    </svg>
  );
}

export const HomeIcon = (p: { className?: string }) => <Icon {...p}><path d="M3 11.5 12 4l9 7.5" /><path d="M5.5 10v9.5h13V10" /><path d="M10 19.5v-5h4v5" /></Icon>;
export const DevicesIcon = (p: { className?: string }) => <Icon {...p}><rect x="3" y="4.5" width="13" height="9.5" rx="1.5" /><path d="M7 18h5" /><rect x="17.5" y="9" width="4" height="10" rx="1" /></Icon>;
export const ServicesIcon = (p: { className?: string }) => <Icon {...p}><rect x="3.5" y="4" width="17" height="6.5" rx="1.5" /><rect x="3.5" y="13.5" width="17" height="6.5" rx="1.5" /><path d="M7 7.25h.01M7 16.75h.01" /></Icon>;
export const GlobeIcon = (p: { className?: string }) => <Icon {...p}><circle cx="12" cy="12" r="8.5" /><path d="M3.5 12h17M12 3.5c2.5 2.6 2.5 14.4 0 17M12 3.5c-2.5 2.6-2.5 14.4 0 17" /></Icon>;
export const BellIcon = (p: { className?: string }) => <Icon {...p}><path d="M6 16.5V11a6 6 0 1 1 12 0v5.5l1.5 1.5h-15Z" /><path d="M10 20.5h4" /></Icon>;
export const HistoryIcon = (p: { className?: string }) => <Icon {...p}><path d="M4 12a8 8 0 1 0 2.3-5.6L4 8.7" /><path d="M4 4v4.7h4.7" /><path d="M12 8v4.5l3 2" /></Icon>;
export const SettingsIcon = (p: { className?: string }) => <Icon {...p}><circle cx="12" cy="12" r="3" /><path d="M12 3v2.5M12 18.5V21M3 12h2.5M18.5 12H21M5.6 5.6l1.8 1.8M16.6 16.6l1.8 1.8M5.6 18.4l1.8-1.8M16.6 7.4l1.8-1.8" /></Icon>;
export const ChipIcon = (p: { className?: string }) => <Icon {...p}><rect x="6" y="6" width="12" height="12" rx="2" /><rect x="9.5" y="9.5" width="5" height="5" rx="0.5" /><path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3" /></Icon>;
export const FamilyIcon = (p: { className?: string }) => <Icon {...p}><circle cx="9" cy="8" r="3" /><path d="M3.5 19a5.5 5.5 0 0 1 11 0" /><circle cx="17" cy="9.5" r="2.5" /><path d="M16 14.6a4.5 4.5 0 0 1 5 4.4" /></Icon>;
export const RouterIcon = (p: { className?: string }) => <Icon {...p}><rect x="3" y="12.5" width="18" height="7" rx="2" /><path d="M7 16h.01M10.5 16h.01" /><path d="M15 12.5 18 5" /><path d="M8.5 8.2a5 5 0 0 1 7 0" /></Icon>;
