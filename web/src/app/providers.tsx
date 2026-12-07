import { Toast } from "@heroui/react";

import { AuthProvider } from "@/lib/auth";
import { SettingsProvider } from "@/lib/settings";
import { ShellDataProvider } from "@/lib/shell-data";

export function AppProviders({ children }: { children: React.ReactNode }) {
  return (
    <>
      <Toast.Provider placement="bottom end" />
      <AuthProvider>
        <SettingsProvider>
          <ShellDataProvider>{children}</ShellDataProvider>
        </SettingsProvider>
      </AuthProvider>
    </>
  );
}
