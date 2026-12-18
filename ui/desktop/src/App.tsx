// SPDX-License-Identifier: MIT

import {
  BarChart3,
  Bug,
  Globe,
  Home,
  Languages,
  Moon,
  Route,
  Rss,
  ScrollText,
  Settings,
  Sun,
} from "lucide-react";
import { Toaster } from "sonner";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { BugReportDialog } from "@/components/BugReportDialog";
import { UpdateDialog } from "@/components/UpdateDialog";
import { HomePage } from "@/pages/HomePage";
import { ServersPage } from "@/pages/ServersPage";
import { SplitPage } from "@/pages/SplitPage";
import { StatisticsPage } from "@/pages/StatisticsPage";
import { SubscriptionsPage } from "@/pages/SubscriptionsPage";
import { LogsPage } from "@/pages/LogsPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { I18nProvider, useI18n } from "@/i18n";
import { ThemeProvider, useTheme } from "@/lib/theme";
import { AppProvider, useApp, type PageId } from "@/state/app-state";

interface NavItem {
  id: PageId;
  labelKey: string;
  icon: typeof Home;
}

const NAV_ITEMS: NavItem[] = [
  { id: "home", labelKey: "nav_home", icon: Home },
  { id: "servers", labelKey: "nav_servers", icon: Globe },
  { id: "split", labelKey: "nav_split", icon: Route },
  { id: "stats", labelKey: "nav_stats", icon: BarChart3 },
  { id: "subscriptions", labelKey: "nav_subscriptions", icon: Rss },
  { id: "logs", labelKey: "nav_logs", icon: ScrollText },
  { id: "settings", labelKey: "nav_settings", icon: Settings },
];

function ShellContent() {
  const { t, language, isRtl } = useI18n();
  const { resolved, toggleTheme } = useTheme();
  const {
    page,
    setPage,
    status,
    isUserMode,
    updateInfo,
    updateDialogOpen,
    setUpdateDialogOpen,
    bugDialogOpen,
    setBugDialogOpen,
    updateUiSettings,
  } = useApp();

  const isConnected = status.state === "running";

  const renderPage = () => {
    switch (page) {
      case "home":
        return <HomePage />;
      case "servers":
        return <ServersPage />;
      case "split":
        return <SplitPage />;
      case "stats":
        return <StatisticsPage />;
      case "subscriptions":
        return <SubscriptionsPage />;
      case "logs":
        return <LogsPage />;
      case "settings":
        return <SettingsPage />;
    }
  };

  return (
    <TooltipProvider delayDuration={250}>
      <div className="flex h-screen w-screen overflow-hidden bg-background text-foreground">
        {/* Sidebar */}
        <aside className="flex w-60 shrink-0 flex-col border-e bg-card/70">
          {/* Brand Header */}
          <div className="flex items-center gap-3 px-4 py-4 border-b">
            <img
              src="/icon.png"
              alt="XSecure"
              className="h-9 w-9 shrink-0 rounded-xl shadow-sm"
            />
            <div className="min-w-0">
              <p className="font-bold leading-tight tracking-tight">{t("app_title")}</p>
              <p className="text-[11px] text-muted-foreground truncate">
                {t("nav_brand_subtitle")}
              </p>
            </div>
          </div>

          {/* Nav Links */}
          <nav className="flex-1 space-y-1 overflow-y-auto p-3" aria-label="Main navigation">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = page === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  data-testid={`nav-${item.id}`}
                  onClick={() => setPage(item.id)}
                  className={`flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition-colors cursor-pointer ${
                    active
                      ? "bg-primary/15 text-primary"
                      : "text-muted-foreground hover:bg-accent hover:text-foreground"
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <span className="truncate">{t(item.labelKey)}</span>
                </button>
              );
            })}
          </nav>

          {/* Footer Quick Controls */}
          <div className="border-t p-3 space-y-2.5">
            <div className="flex items-center justify-between px-1">
              <Badge variant={isConnected ? "vpn" : "secondary"} className="text-[11px]">
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    isConnected ? "bg-vpn animate-pulse" : "bg-muted-foreground"
                  }`}
                />
                {isConnected ? t("status_connected") : t("status_stopped")}
              </Badge>
              {isUserMode && (
                <Badge variant="direct" className="text-[10px]">
                  {t("hybrid_user_mode")}
                </Badge>
              )}
            </div>

            <div className="flex items-center justify-between gap-1">
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={t("settings_language")}
                    onClick={() =>
                      void updateUiSettings({ language: language === "en" ? "fa" : "en" })
                    }
                  >
                    <Languages className="h-4 w-4" />
                  </Button>
                </TooltipTrigger>
                <TooltipContent>{language === "en" ? "فارسی (RTL)" : "English (LTR)"}</TooltipContent>
              </Tooltip>

              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={t("theme_toggle")}
                    onClick={toggleTheme}
                  >
                    {resolved === "dark" ? (
                      <Sun className="h-4 w-4" />
                    ) : (
                      <Moon className="h-4 w-4" />
                    )}
                  </Button>
                </TooltipTrigger>
                <TooltipContent>{t("theme_toggle")}</TooltipContent>
              </Tooltip>

              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={t("bug_btn_open")}
                    onClick={() => setBugDialogOpen(true)}
                  >
                    <Bug className="h-4 w-4" />
                  </Button>
                </TooltipTrigger>
                <TooltipContent>{t("bug_btn_tooltip")}</TooltipContent>
              </Tooltip>
            </div>
          </div>
        </aside>

        {/* Main Content */}
        {page === "split" ? (
          <main className="flex min-h-0 flex-1 flex-col overflow-hidden p-0">{renderPage()}</main>
        ) : (
          <main className="flex-1 overflow-y-auto p-6">
            <div className="mx-auto max-w-5xl">{renderPage()}</div>
          </main>
        )}
      </div>

      {/* Dialogs */}
      <BugReportDialog open={bugDialogOpen} onOpenChange={setBugDialogOpen} />
      <UpdateDialog
        open={updateDialogOpen}
        onOpenChange={setUpdateDialogOpen}
        info={updateInfo}
        isConnected={isConnected}
      />

      <Toaster
        position={isRtl ? "bottom-left" : "bottom-right"}
        theme={resolved}
        richColors
        closeButton
      />
    </TooltipProvider>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <I18nProvider>
        <AppProvider>
          <ShellContent />
        </AppProvider>
      </I18nProvider>
    </ThemeProvider>
  );
}

export default App;
