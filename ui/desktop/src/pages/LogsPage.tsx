// SPDX-License-Identifier: MIT

import { useMemo, useState } from "react";
import { Copy, FolderOpen, Search } from "lucide-react";
import { toast } from "sonner";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { ScrollArea } from "@/components/ui/scroll-area";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";
import { ipc } from "@/lib/ipc";

const LEVEL_RANK: Record<string, number> = {
  DEBUG: 0,
  INFO: 1,
  WARN: 2,
  ERROR: 3,
  PANIC: 4,
};

export function LogsPage() {
  const { t } = useI18n();
  const { logs } = useApp();
  const [search, setSearch] = useState("");
  const [levelFilter, setLevelFilter] = useState("all");
  const [sourceFilter, setSourceFilter] = useState("all");

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const minRank =
      levelFilter === "info"
        ? 1
        : levelFilter === "warn"
        ? 2
        : levelFilter === "error"
        ? 3
        : -1;
    return logs.filter((entry) => {
      if (minRank >= 0) {
        const rank = LEVEL_RANK[entry.level.toUpperCase()] ?? 1;
        if (rank < minRank) return false;
      }
      if (sourceFilter !== "all" && entry.source.toLowerCase() !== sourceFilter) {
        return false;
      }
      if (
        q &&
        !entry.message.toLowerCase().includes(q) &&
        !entry.source.toLowerCase().includes(q) &&
        !entry.level.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [levelFilter, logs, search, sourceFilter]);

  const handleCopyVisible = async () => {
    const text = filtered
      .map((l) => `[${l.ts}] [${l.level}] [${l.source}] ${l.message}`)
      .join("\n");
    try {
      await navigator.clipboard.writeText(text);
      toast.success(t("bug_copied_title"));
    } catch {
      toast.error(t("profiles_clipboard_empty"));
    }
  };

  return (
    <div className="space-y-4">
      <Card>
        <CardContent className="p-4 flex flex-wrap items-center gap-2.5">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="pointer-events-none absolute start-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t("logs_filter_placeholder")}
              className="ps-8"
            />
          </div>
          <Select value={levelFilter} onValueChange={setLevelFilter}>
            <SelectTrigger className="w-36">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t("logs_level_all")}</SelectItem>
              <SelectItem value="info">{t("logs_level_info")}</SelectItem>
              <SelectItem value="warn">{t("logs_level_warn")}</SelectItem>
              <SelectItem value="error">{t("logs_level_error")}</SelectItem>
            </SelectContent>
          </Select>
          <Select value={sourceFilter} onValueChange={setSourceFilter}>
            <SelectTrigger className="w-36">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t("logs_src_all")}</SelectItem>
              <SelectItem value="service">{t("logs_src_service")}</SelectItem>
              <SelectItem value="engine">{t("logs_src_engine")}</SelectItem>
              <SelectItem value="ui">{t("logs_src_ui")}</SelectItem>
            </SelectContent>
          </Select>
          <Button variant="outline" size="sm" onClick={() => void handleCopyVisible()}>
            <Copy className="h-4 w-4" />
            {t("logs_copy_all")}
          </Button>
          <Button variant="outline" size="sm" onClick={() => void ipc.openLogFolder()}>
            <FolderOpen className="h-4 w-4" />
            {t("btn_open_logs")}
          </Button>
        </CardContent>
      </Card>

      <Card>
        <ScrollArea className="h-[520px] p-4">
          {filtered.length === 0 ? (
            <p className="py-12 text-center text-sm text-muted-foreground">
              {t("logs_empty")}
            </p>
          ) : (
            <div className="space-y-1.5 font-mono text-xs">
              {filtered.map((entry, idx) => {
                const lvl = entry.level.toUpperCase();
                return (
                  <div
                    key={`${entry.ts}-${idx}`}
                    className="flex items-start gap-2 rounded-md px-2 py-1 hover:bg-muted/40"
                  >
                    <span className="shrink-0 text-muted-foreground tabular-nums">
                      {entry.ts.slice(11, 19) || entry.ts}
                    </span>
                    <Badge
                      variant={
                        lvl === "ERROR" || lvl === "PANIC"
                          ? "destructive"
                          : lvl === "WARN"
                          ? "warning"
                          : "secondary"
                      }
                      className="text-[10px] shrink-0"
                    >
                      {lvl}
                    </Badge>
                    <span className="shrink-0 text-primary">[{entry.source}]</span>
                    <span className="break-all text-foreground">{entry.message}</span>
                  </div>
                );
              })}
            </div>
          )}
        </ScrollArea>
      </Card>
    </div>
  );
}
