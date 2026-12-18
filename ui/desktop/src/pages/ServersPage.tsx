// SPDX-License-Identifier: MIT

import React, { useMemo, useRef, useState } from "react";
import {
  CheckCircle2,
  ClipboardPaste,
  Copy,
  FileUp,
  Gauge,
  Globe,
  Loader2,
  Plus,
  QrCode,
  Search,
  Trash2,
  Zap,
} from "lucide-react";
import { toast } from "sonner";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Switch } from "@/components/ui/switch";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { QrCodeModal } from "@/components/QrCodeModal";
import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";
import { ipc, type PingEntry, type ProfileSummary } from "@/lib/ipc";
import { engineDisplayName, formatTemplate } from "@/lib/format";

export function ServersPage() {
  const { t } = useI18n();
  const {
    profiles,
    status,
    switchingTargetId,
    selectedProfileId,
    setSelectedProfileId,
    refreshProfiles,
    switchServer,
  } = useApp();

  const [query, setQuery] = useState("");
  const [groupFilter, setGroupFilter] = useState<string>("__all__");
  const [pings, setPings] = useState<Record<string, PingEntry>>({});
  const [testing, setTesting] = useState(false);
  const [importText, setImportText] = useState("");
  const [qrState, setQrState] = useState<{ open: boolean; title: string; link: string }>({
    open: false,
    title: "",
    link: "",
  });
  const [removeTarget, setRemoveTarget] = useState<ProfileSummary | null>(null);
  const [customOpen, setCustomOpen] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Custom engine dialog state
  const [customKind, setCustomKind] = useState<"tor" | "psiphon" | "openconnect">("tor");
  const [customName, setCustomName] = useState("");
  const [torBridgesMode, setTorBridgesMode] = useState(false);
  const [torBridges, setTorBridges] = useState("");
  const [psiphonRegion, setPsiphonRegion] = useState("");
  const [ocHost, setOcHost] = useState("");
  const [ocPort, setOcPort] = useState("443");
  const [ocProtocol, setOcProtocol] = useState("anyconnect");
  const [ocUser, setOcUser] = useState("");
  const [ocPass, setOcPass] = useState("");
  const [ocAuthGroup, setOcAuthGroup] = useState("");
  const [ocCert, setOcCert] = useState("");

  const groups = useMemo(() => {
    const set = new Set<string>();
    profiles.forEach((p) => set.add(p.group || t("profiles_ungrouped")));
    return Array.from(set).sort();
  }, [profiles, t]);

  const grouped = useMemo(() => {
    const q = query.trim().toLowerCase();
    const map = new Map<string, ProfileSummary[]>();
    for (const p of profiles) {
      const g = p.group || t("profiles_ungrouped");
      if (groupFilter !== "__all__" && g !== groupFilter) continue;
      if (
        q &&
        !p.name.toLowerCase().includes(q) &&
        !p.server.toLowerCase().includes(q) &&
        !p.protocol.toLowerCase().includes(q)
      ) {
        continue;
      }
      const list = map.get(g) ?? [];
      list.push(p);
      map.set(g, list);
    }
    return Array.from(map.entries());
  }, [groupFilter, profiles, query, t]);

  const handleImportText = async (text: string) => {
    const trimmed = text.trim();
    if (!trimmed) {
      toast.error(t("profiles_clipboard_empty"));
      return;
    }
    try {
      const res = await ipc.importProfiles(trimmed);
      await refreshProfiles();
      if (res.added.length > 0) {
        toast.success(formatTemplate(t("profiles_added"), res.added.length));
        setImportText("");
      }
      if (res.duplicates && res.duplicates > 0) {
        toast.info(formatTemplate(t("profiles_duplicates"), res.duplicates));
      }
      if (res.errors.length > 0) {
        toast.error(formatTemplate(t("profiles_rejected"), res.errors.length, res.errors[0]));
      }
      if (res.added.length === 0 && res.errors.length === 0 && !res.duplicates) {
        toast.info(t("profiles_nothing_imported"));
      }
    } catch (e) {
      toast.error(String(e));
    }
  };

  const handlePasteClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText();
      await handleImportText(text);
    } catch {
      toast.error(t("profiles_clipboard_empty"));
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    await handleImportText(text);
    e.target.value = "";
  };

  const handleTest = async (urlTest: boolean) => {
    if (profiles.length === 0) return;
    setTesting(true);
    try {
      const ids = profiles.map((p) => p.id);
      const entries = urlTest
        ? await ipc.urlTestProfiles(ids)
        : await ipc.pingProfiles(ids);
      const map: Record<string, PingEntry> = {};
      entries.forEach((en) => {
        map[en.id] = en;
      });
      setPings(map);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setTesting(false);
    }
  };

  const handleCopyLink = async (p: ProfileSummary) => {
    try {
      const link = await ipc.exportProfile(p.id);
      await navigator.clipboard.writeText(link);
      toast.success(formatTemplate(t("profiles_copied_link"), p.name));
    } catch (e) {
      toast.error(String(e));
    }
  };

  const handleShowQr = async (p: ProfileSummary) => {
    try {
      const link = await ipc.exportProfile(p.id);
      setQrState({ open: true, title: p.name, link });
    } catch (e) {
      toast.error(String(e));
    }
  };

  const handleRemoveConfirm = async () => {
    if (!removeTarget) return;
    try {
      await ipc.removeProfile(removeTarget.id);
      await refreshProfiles();
    } catch (e) {
      toast.error(String(e));
    } finally {
      setRemoveTarget(null);
    }
  };

  const handleAddCustom = async () => {
    if (customKind === "tor") {
      const lines = torBridges
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      if (torBridgesMode && lines.length === 0) {
        toast.error(t("tor_err_no_bridges"));
        return;
      }
      await ipc.addCustomProfile({
        kind: "tor",
        name: customName.trim() || undefined,
        use_bridges: torBridgesMode,
        bridges: torBridgesMode ? lines : [],
      });
    } else if (customKind === "psiphon") {
      const reg = psiphonRegion.trim().toUpperCase();
      if (reg && reg !== "AUTO" && !/^[A-Z]{2}$/.test(reg)) {
        toast.error(t("psiphon_err_region"));
        return;
      }
      await ipc.addCustomProfile({
        kind: "psiphon",
        name: customName.trim() || undefined,
        region: reg === "AUTO" || !reg ? undefined : reg,
      });
    } else {
      const host = ocHost.trim();
      const port = Number(ocPort);
      if (!host || /[\s"'/@]/.test(host) || host.startsWith("-")) {
        toast.error(t("oc_err_bad_host"));
        return;
      }
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        toast.error(t("oc_err_bad_port"));
        return;
      }
      await ipc.addCustomProfile({
        kind: "openconnect",
        name: customName.trim() || undefined,
        host,
        port,
        protocol: ocProtocol,
        username: ocUser.trim() || undefined,
        password: ocPass || undefined,
        authgroup: ocAuthGroup.trim() || undefined,
        servercert: ocCert.trim() || undefined,
      });
    }
    await refreshProfiles();
    setCustomOpen(false);
    setCustomName("");
    setTorBridges("");
    setOcPass("");
  };

  return (
    <div className="space-y-5">
      {/* Import Toolbar */}
      <Card>
        <CardContent className="p-4 space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <Input
              value={importText}
              onChange={(e) => setImportText(e.target.value)}
              placeholder={t("profiles_import_placeholder")}
              className="flex-1 min-w-[220px]"
            />
            <Button onClick={() => void handleImportText(importText)}>
              <Plus className="h-4 w-4" />
              {t("btn_import")}
            </Button>
            <Button variant="outline" onClick={() => void handlePasteClipboard()}>
              <ClipboardPaste className="h-4 w-4" />
              {t("btn_paste")}
            </Button>
            <Button variant="outline" onClick={() => fileInputRef.current?.click()}>
              <FileUp className="h-4 w-4" />
              {t("btn_import_file")}
            </Button>
            <input
              ref={fileInputRef}
              type="file"
              accept=".conf,.json,.txt"
              className="hidden"
              onChange={(e) => void handleFileChange(e)}
            />
            <Button variant="secondary" onClick={() => setCustomOpen(true)}>
              {t("btn_add_tor_psiphon")}
            </Button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative flex-1 min-w-[180px]">
              <Search className="pointer-events-none absolute start-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={t("server_search_placeholder")}
                className="ps-8"
              />
            </div>
            <Select value={groupFilter} onValueChange={setGroupFilter}>
              <SelectTrigger className="w-44">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="__all__">{t("profiles_all_groups")}</SelectItem>
                {groups.map((g) => (
                  <SelectItem key={g} value={g}>
                    {g}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Button variant="outline" disabled={testing} onClick={() => void handleTest(false)}>
              {testing ? <Loader2 className="h-4 w-4 animate-spin" /> : <Gauge className="h-4 w-4" />}
              {t("btn_test_all")}
            </Button>
            <Button variant="outline" disabled={testing} onClick={() => void handleTest(true)}>
              <Zap className="h-4 w-4" />
              {t("btn_url_test")}
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Grouped Server Lists */}
      {grouped.length === 0 ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-muted-foreground">
            {t("profiles_empty")}
          </CardContent>
        </Card>
      ) : (
        grouped.map(([group, list]) => (
          <div key={group} className="space-y-2">
            <div className="flex items-center justify-between px-1">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                {group}
              </h2>
              <Badge variant="secondary" className="tabular-nums">
                {list.length}
              </Badge>
            </div>
            <div className="grid gap-2.5 md:grid-cols-2">
              {list.map((p) => {
                const isActive = status.active_profile_id === p.id;
                const isSelected = !status.active_profile_id && selectedProfileId === p.id;
                const isSwitchingThis = switchingTargetId === p.id;
                const ping = pings[p.id];
                const engineLabel = engineDisplayName(p.engine, t);

                return (
                  <Card
                    key={p.id}
                    data-testid={`server-card-${p.id}`}
                    className={`transition-all cursor-pointer hover:border-primary/50 ${
                      isActive
                        ? "border-vpn bg-vpn/5"
                        : isSelected
                        ? "border-primary/60"
                        : ""
                    }`}
                    onClick={() => {
                      if (status.state === "running") {
                        void switchServer(p.id);
                      } else {
                        setSelectedProfileId(p.id);
                      }
                    }}
                  >
                    <CardContent className="p-4 flex items-center justify-between gap-3">
                      <div className="min-w-0 space-y-1">
                        <div className="flex items-center gap-2">
                          <Globe
                            className={`h-4 w-4 shrink-0 ${
                              isActive ? "text-vpn" : "text-muted-foreground"
                            }`}
                          />
                          <p className="font-medium truncate">{p.name}</p>
                          {isActive && (
                            <Badge variant="vpn">
                              <CheckCircle2 className="h-3 w-3" />
                              {t("server_active_badge")}
                            </Badge>
                          )}
                          {isSwitchingThis && (
                            <Loader2 className="h-3.5 w-3.5 animate-spin text-warning" />
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                          <span className="font-mono truncate max-w-[180px]">
                            {p.server}:{p.port}
                          </span>
                          <Badge variant="secondary" className="text-[10px]">
                            {p.protocol.toUpperCase()}
                          </Badge>
                          {engineLabel && (
                            <Badge variant="outline" className="text-[10px]">
                              {engineLabel}
                            </Badge>
                          )}
                          {p.tcp_only && (
                            <Badge variant="warning" className="text-[10px]">
                              {t("tcp_only_badge")}
                            </Badge>
                          )}
                          {ping && (
                            <span
                              className={`tabular-nums font-medium ${
                                ping.error || ping.ms == null
                                  ? "text-destructive"
                                  : ping.ms < 100
                                  ? "text-vpn"
                                  : "text-warning"
                              }`}
                            >
                              {ping.error || ping.ms == null
                                ? t("profiles_ping_failed")
                                : `${ping.ms} ms`}
                            </span>
                          )}
                        </div>
                      </div>

                      <div
                        className="flex items-center gap-1 shrink-0"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <Button
                          variant="ghost"
                          size="icon"
                          aria-label={formatTemplate(t("profiles_copy_link_named"), p.name)}
                          onClick={() => void handleCopyLink(p)}
                        >
                          <Copy className="h-4 w-4" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          aria-label={formatTemplate(t("profiles_qr_named"), p.name)}
                          onClick={() => void handleShowQr(p)}
                        >
                          <QrCode className="h-4 w-4" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          aria-label={formatTemplate(t("profiles_remove_named"), p.name)}
                          onClick={() => setRemoveTarget(p)}
                        >
                          <Trash2 className="h-4 w-4 text-destructive" />
                        </Button>
                      </div>
                    </CardContent>
                  </Card>
                );
              })}
            </div>
          </div>
        ))
      )}

      {/* QR Code Modal */}
      <QrCodeModal
        open={qrState.open}
        onOpenChange={(open) => setQrState((s) => ({ ...s, open }))}
        title={qrState.title}
        link={qrState.link}
      />

      {/* Delete Confirmation */}
      <AlertDialog
        open={removeTarget !== null}
        onOpenChange={(open) => !open && setRemoveTarget(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("profiles_remove_title")}</AlertDialogTitle>
            <AlertDialogDescription>
              {formatTemplate(t("profiles_remove_confirm"), removeTarget?.name ?? "")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("btn_cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => void handleRemoveConfirm()}>
              {t("btn_remove")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Add Tor / Psiphon / OpenConnect Dialog */}
      <Dialog open={customOpen} onOpenChange={setCustomOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("tor_psiphon_title")}</DialogTitle>
          </DialogHeader>
          <div className="space-y-3">
            <div className="space-y-1.5">
              <Label>{t("tor_psiphon_kind")}</Label>
              <Select
                value={customKind}
                onValueChange={(v) => setCustomKind(v as "tor" | "psiphon" | "openconnect")}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="tor">{t("tor_kind_tor")}</SelectItem>
                  <SelectItem value="psiphon">{t("tor_kind_psiphon")}</SelectItem>
                  <SelectItem value="openconnect">{t("tor_kind_openconnect")}</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-1.5">
              <Label>{t("tor_name_label")}</Label>
              <Input
                value={customName}
                onChange={(e) => setCustomName(e.target.value)}
                placeholder={
                  customKind === "tor"
                    ? t("tor_name_placeholder")
                    : customKind === "psiphon"
                    ? t("psiphon_name_placeholder")
                    : t("oc_name_placeholder")
                }
              />
            </div>

            {customKind === "tor" && (
              <>
                <div className="flex items-center justify-between rounded-lg border px-3 py-2">
                  <Label>{t("tor_mode_bridges")}</Label>
                  <Switch checked={torBridgesMode} onCheckedChange={setTorBridgesMode} />
                </div>
                {torBridgesMode && (
                  <div className="space-y-1.5">
                    <Label>{t("tor_bridges_label")}</Label>
                    <Textarea
                      value={torBridges}
                      onChange={(e) => setTorBridges(e.target.value)}
                      placeholder={t("tor_bridges_placeholder")}
                    />
                  </div>
                )}
              </>
            )}

            {customKind === "psiphon" && (
              <div className="space-y-1.5">
                <Label>{t("psiphon_region_label")}</Label>
                <Input
                  value={psiphonRegion}
                  onChange={(e) => setPsiphonRegion(e.target.value)}
                  placeholder={t("psiphon_region_placeholder")}
                />
              </div>
            )}

            {customKind === "openconnect" && (
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1.5 sm:col-span-2">
                  <Label>{t("oc_host_label")}</Label>
                  <Input
                    value={ocHost}
                    onChange={(e) => setOcHost(e.target.value)}
                    placeholder={t("oc_host_placeholder")}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>{t("oc_port_label")}</Label>
                  <Input value={ocPort} onChange={(e) => setOcPort(e.target.value)} />
                </div>
                <div className="space-y-1.5">
                  <Label>{t("oc_protocol_label")}</Label>
                  <Select value={ocProtocol} onValueChange={setOcProtocol}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="anyconnect">AnyConnect</SelectItem>
                      <SelectItem value="gp">GlobalProtect</SelectItem>
                      <SelectItem value="pulse">Pulse</SelectItem>
                      <SelectItem value="nc">Juniper NC</SelectItem>
                      <SelectItem value="f5">F5</SelectItem>
                      <SelectItem value="fortinet">Fortinet</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1.5">
                  <Label>{t("oc_user_label")}</Label>
                  <Input
                    value={ocUser}
                    onChange={(e) => setOcUser(e.target.value)}
                    placeholder={t("oc_user_placeholder")}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>{t("oc_pass_label")}</Label>
                  <Input
                    type="password"
                    value={ocPass}
                    onChange={(e) => setOcPass(e.target.value)}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>{t("oc_authgroup_label")}</Label>
                  <Input
                    value={ocAuthGroup}
                    onChange={(e) => setOcAuthGroup(e.target.value)}
                    placeholder={t("oc_authgroup_placeholder")}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>{t("oc_servercert_label")}</Label>
                  <Input
                    value={ocCert}
                    onChange={(e) => setOcCert(e.target.value)}
                    placeholder={t("oc_servercert_placeholder")}
                  />
                </div>
              </div>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCustomOpen(false)}>
              {t("btn_cancel")}
            </Button>
            <Button onClick={() => void handleAddCustom()}>{t("btn_add")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
