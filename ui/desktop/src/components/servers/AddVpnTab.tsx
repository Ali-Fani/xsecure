// SPDX-License-Identifier: MIT

import { useRef, useState } from "react";
import { ClipboardPaste, FileUp, KeyRound, Loader2, Lock, Network, Plus, ShieldCheck, Waves } from "lucide-react";
import { toast } from "sonner";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Switch } from "@/components/ui/switch";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useI18n } from "@/i18n";
import { ipc } from "@/lib/ipc";
import {
  IKEV2_AUTH_METHODS,
  buildIkeV2Link,
  formatIkeV2Host,
  type IkeV2AuthMethod,
} from "@/lib/ikev2-link";

type Kind = "wireguard" | "tor" | "psiphon" | "openconnect" | "ikev2" | "links";

const HAS_CONTROL = /[\u0000-\u001f\u007f"\\]/;

interface Props {
  /** Imports raw text via ipc.importProfiles and reports; resolves true when something was added. */
  onImportText: (text: string) => Promise<boolean>;
  /** Called after a custom profile was created. */
  onCustomAdded: (id: string) => Promise<void> | void;
  onPasteClipboard: () => Promise<string | null>;
}

export function AddVpnTab({ onImportText, onCustomAdded, onPasteClipboard }: Props) {
  const { t } = useI18n();
  const [kind, setKind] = useState<Kind>("wireguard");
  const [busy, setBusy] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const fileRef = useRef<HTMLInputElement | null>(null);

  const [text, setText] = useState("");
  const [name, setName] = useState("");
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
  const [ikeHost, setIkeHost] = useState("");
  const [ikeAuth, setIkeAuth] = useState<IkeV2AuthMethod>("eap-mschapv2");
  const [ikeUser, setIkeUser] = useState("");
  const [ikePass, setIkePass] = useState("");

  // Psiphon is hidden until there is a network file to ship (Psiphon Inc. credentials or our own server).
  const showPsiphon: boolean = false;

  const allTiles: { id: Kind; label: string; desc: string; icon: typeof Network }[] = [
    { id: "wireguard", label: t("addvpn_wg"), desc: t("addvpn_wg_desc"), icon: KeyRound },
    { id: "tor", label: t("tor_kind_tor"), desc: t("addvpn_tor_desc"), icon: Waves },
    { id: "psiphon", label: t("tor_kind_psiphon"), desc: t("addvpn_psiphon_desc"), icon: ShieldCheck },
    { id: "openconnect", label: t("tor_kind_openconnect"), desc: t("addvpn_oc_desc"), icon: Network },
    { id: "ikev2", label: t("engine_ikev2"), desc: t("addvpn_ikev2_desc"), icon: Lock },
    { id: "links", label: t("addvpn_links"), desc: t("addvpn_links_desc"), icon: Plus },
  ];
  const tiles = allTiles.filter((tile) => showPsiphon || tile.id !== "psiphon");

  const importText = async () => {
    setBusy(true);
    try {
      if (await onImportText(text)) setText("");
    } finally {
      setBusy(false);
    }
  };

  const readFile = async (file: File | undefined) => {
    if (!file) return;
    const content = await file.text();
    setBusy(true);
    try {
      await onImportText(content);
    } finally {
      setBusy(false);
    }
  };

  const pasteInto = async () => {
    const clip = await onPasteClipboard();
    if (clip) setText(clip);
  };

  const addCustom = async () => {
    try {
      setBusy(true);
      let id: string;
      const label = name.trim();
      if (label && HAS_CONTROL.test(label)) {
        toast.error(t("tor_err_bad_name"));
        return;
      }
      if (kind === "tor") {
        const lines = torBridges
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean);
        if (torBridgesMode && lines.length === 0) {
          toast.error(t("tor_err_no_bridges"));
          return;
        }
        if (torBridgesMode && lines.some((l) => HAS_CONTROL.test(l))) {
          toast.error(t("tor_err_bad_bridge"));
          return;
        }
        id = await ipc.addCustomProfile({
          kind: "tor",
          name: label || undefined,
          use_bridges: torBridgesMode,
          bridges: torBridgesMode ? lines : [],
        });
      } else if (kind === "psiphon") {
        const reg = psiphonRegion.trim().toUpperCase();
        if (reg && reg !== "AUTO" && !/^[A-Z]{2}$/.test(reg)) {
          toast.error(t("psiphon_err_region"));
          return;
        }
        id = await ipc.addCustomProfile({
          kind: "psiphon",
          name: label || undefined,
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
        id = await ipc.addCustomProfile({
          kind: "openconnect",
          name: label || undefined,
          host,
          port,
          protocol: ocProtocol,
          username: ocUser.trim() || undefined,
          password: ocPass || undefined,
          authgroup: ocAuthGroup.trim() || undefined,
          servercert: ocCert.trim() || undefined,
        });
      }
      setName("");
      setTorBridges("");
      setOcPass("");
      await onCustomAdded(id);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  };

  const addIkeV2 = async () => {
    const label = name.trim();
    const username = ikeUser.trim();
    if (label && HAS_CONTROL.test(label)) {
      toast.error(t("tor_err_bad_name"));
      return;
    }
    if (!formatIkeV2Host(ikeHost)) {
      toast.error(t("oc_err_bad_host"));
      return;
    }
    if (!username || !ikePass) {
      toast.error(t("ikev2_err_credentials"));
      return;
    }
    setBusy(true);
    try {
      const link = buildIkeV2Link({
        host: ikeHost,
        username,
        password: ikePass,
        auth: ikeAuth,
        name: label || undefined,
      });
      // onImportText reports success, duplicates and errors itself.
      if (await onImportText(link)) {
        setName("");
        setIkePass("");
      }
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  };

  const pasteBox = (placeholder: string) => (
    <div className="space-y-3">
      <Textarea
        value={text}
        onChange={(e) => setText(e.target.value)}
        placeholder={placeholder}
        className="min-h-[140px] font-mono text-xs"
      />
      <div className="flex flex-wrap gap-2">
        <Button disabled={busy || !text.trim()} onClick={() => void importText()}>
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />}
          {t("btn_import")}
        </Button>
        <Button variant="outline" onClick={() => void pasteInto()}>
          <ClipboardPaste className="h-4 w-4" />
          {t("btn_paste")}
        </Button>
        <Button variant="outline" onClick={() => fileRef.current?.click()}>
          <FileUp className="h-4 w-4" />
          {t("btn_import_file")}
        </Button>
      </div>
    </div>
  );

  return (
    <div className="space-y-4">
      <input
        ref={fileRef}
        type="file"
        accept=".conf,.ovpn,.json,.txt"
        className="hidden"
        onChange={(e) => {
          void readFile(e.target.files?.[0]);
          e.target.value = "";
        }}
      />
      <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-6">
        {tiles.map((tile) => {
          const Icon = tile.icon;
          const active = kind === tile.id;
          return (
            <button
              key={tile.id}
              type="button"
              data-testid={`addvpn-tile-${tile.id}`}
              aria-pressed={active}
              onClick={() => setKind(tile.id)}
              className={`rounded-xl border p-3 text-start transition-colors cursor-pointer ${
                active ? "border-primary bg-primary/10" : "hover:border-primary/50 hover:bg-accent"
              }`}
            >
              <Icon className={`h-5 w-5 mb-2 ${active ? "text-primary" : "text-muted-foreground"}`} />
              <p className="text-sm font-semibold">{tile.label}</p>
              <p className="text-xs text-muted-foreground mt-0.5">{tile.desc}</p>
            </button>
          );
        })}
      </div>

      <Card>
        <CardContent className="p-5 space-y-4">
          {kind === "wireguard" && (
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragOver(true);
              }}
              onDragLeave={() => setDragOver(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragOver(false);
                void readFile(e.dataTransfer.files?.[0]);
              }}
              className={`space-y-3 rounded-lg ${dragOver ? "ring-2 ring-primary" : ""}`}
            >
              <p className="text-sm text-muted-foreground">{t("addvpn_wg_hint")}</p>
              {pasteBox("[Interface]\nPrivateKey = …\n\n[Peer]\n…   |   awg://…   |   wg://…")}
            </div>
          )}

          {kind === "links" && (
            <div className="space-y-3">
              <p className="text-sm text-muted-foreground">{t("addvpn_links_hint")}</p>
              {pasteBox(t("profiles_import_placeholder"))}
            </div>
          )}

          {(kind === "tor" || kind === "psiphon" || kind === "openconnect" || kind === "ikev2") && (
            <div className="space-y-3 max-w-2xl">
              <div className="space-y-1.5">
                <Label>{t("tor_name_label")}</Label>
                <Input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={
                    kind === "tor"
                      ? t("tor_name_placeholder")
                      : kind === "psiphon"
                      ? t("psiphon_name_placeholder")
                      : kind === "openconnect"
                      ? t("oc_name_placeholder")
                      : t("ikev2_name_placeholder")
                  }
                />
              </div>

              {kind === "tor" && (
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
                        className="font-mono text-xs"
                      />
                    </div>
                  )}
                </>
              )}

              {kind === "psiphon" && (
                <div className="space-y-1.5">
                  <Label>{t("psiphon_region_label")}</Label>
                  <Input
                    value={psiphonRegion}
                    onChange={(e) => setPsiphonRegion(e.target.value)}
                    placeholder={t("psiphon_region_placeholder")}
                  />
                </div>
              )}

              {kind === "openconnect" && (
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
                        <SelectItem value="fortinet">Fortinet</SelectItem>
                        <SelectItem value="pulse">Pulse</SelectItem>
                        <SelectItem value="nc">Juniper NC</SelectItem>
                        <SelectItem value="f5">F5</SelectItem>
                        <SelectItem value="array">Array</SelectItem>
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
                    <Input type="password" value={ocPass} onChange={(e) => setOcPass(e.target.value)} />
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

              {kind === "ikev2" && (
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <Label htmlFor="ikev2-host">{t("oc_host_label")}</Label>
                    <Input
                      id="ikev2-host"
                      value={ikeHost}
                      onChange={(e) => setIkeHost(e.target.value)}
                      placeholder={t("oc_host_placeholder")}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="ikev2-user">{t("ikev2_user_label")}</Label>
                    <Input id="ikev2-user" value={ikeUser} onChange={(e) => setIkeUser(e.target.value)} />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="ikev2-pass">{t("ikev2_pass_label")}</Label>
                    <Input
                      id="ikev2-pass"
                      type="password"
                      value={ikePass}
                      onChange={(e) => setIkePass(e.target.value)}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label>{t("ikev2_auth_label")}</Label>
                    <Select value={ikeAuth} onValueChange={(v) => setIkeAuth(v as IkeV2AuthMethod)}>
                      <SelectTrigger data-testid="ikev2-auth">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {IKEV2_AUTH_METHODS.map((m) => (
                          <SelectItem key={m.value} value={m.value}>
                            {m.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <p className="text-xs text-muted-foreground sm:col-span-2">{t("ikev2_hint")}</p>
                </div>
              )}

              <Button
                data-testid="addvpn-submit"
                disabled={busy}
                onClick={() => void (kind === "ikev2" ? addIkeV2() : addCustom())}
              >
                {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />}
                {t("btn_add")}
              </Button>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
