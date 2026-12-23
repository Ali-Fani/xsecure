// SPDX-License-Identifier: MIT

import { useEffect, useState } from "react";
import { toast } from "sonner";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Separator } from "@/components/ui/separator";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useApp } from "@/state/app-state";
import { useI18n } from "@/i18n";

const DEFAULT_REMOTE_DNS = "https://1.1.1.1/dns-query";

/** TUN stack, system proxy, LAN access, DNS and kill switch. */
export function ConnectionTab() {
  const { t } = useI18n();
  const { settings, uiSettings, isUserMode, saveSettings, updateUiSettings } = useApp();

  const [proxyPort, setProxyPort] = useState(
    settings.proxy_port ? String(settings.proxy_port) : ""
  );
  const [proxyBypass, setProxyBypass] = useState(uiSettings.proxy_bypass);
  const [remoteDns, setRemoteDns] = useState(settings.remote_dns ?? DEFAULT_REMOTE_DNS);
  const [localDns, setLocalDns] = useState(settings.local_dns ?? "");
  const [geoipUrl, setGeoipUrl] = useState(settings.geoip_url ?? "");
  const [geositeUrl, setGeositeUrl] = useState(settings.geosite_url ?? "");

  // Per field, so saving one setting does not throw away a value being typed in another.
  useEffect(() => {
    setProxyPort(settings.proxy_port ? String(settings.proxy_port) : "");
  }, [settings.proxy_port]);
  useEffect(() => setRemoteDns(settings.remote_dns ?? DEFAULT_REMOTE_DNS), [settings.remote_dns]);
  useEffect(() => setLocalDns(settings.local_dns ?? ""), [settings.local_dns]);
  useEffect(() => setGeoipUrl(settings.geoip_url ?? ""), [settings.geoip_url]);
  useEffect(() => setGeositeUrl(settings.geosite_url ?? ""), [settings.geosite_url]);
  useEffect(() => setProxyBypass(uiSettings.proxy_bypass), [uiSettings.proxy_bypass]);

  const handleSaveProxy = async () => {
    const trimmed = proxyPort.trim();
    let parsed: number | null = null;
    if (trimmed) {
      const n = Number(trimmed);
      if (!Number.isInteger(n) || n < 1024 || n > 65535) {
        toast.error(t("settings_proxy_port_invalid"));
        return;
      }
      parsed = n;
    }
    await updateUiSettings({ proxy_bypass: proxyBypass });
    await saveSettings({ proxy_port: parsed });
  };

  const handleSaveDns = async () => {
    await saveSettings({
      remote_dns: remoteDns.trim() || DEFAULT_REMOTE_DNS,
      local_dns: localDns.trim() || null,
      geoip_url: geoipUrl.trim() || null,
      geosite_url: geositeUrl.trim() || null,
    });
  };

  return (
    <>
      {/* Network & TUN Settings (kill switch, LAN access, auto-connect, TUN) */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("settings_tun_stack")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-0.5">
              <Label>{t("settings_ks")}</Label>
              <p className="text-xs text-muted-foreground">{t("settings_ks_desc")}</p>
            </div>
            <Switch
              disabled={isUserMode}
              checked={settings.kill_switch}
              onCheckedChange={(checked) =>
                void saveSettings({ kill_switch: checked })
              }
            />
          </div>
          <Separator />
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-0.5">
              <Label>{t("settings_allow_lan")}</Label>
              <p className="text-xs text-muted-foreground">{t("settings_allow_lan_desc")}</p>
            </div>
            <Switch
              checked={Boolean(settings.allow_lan)}
              onCheckedChange={(checked) =>
                void saveSettings({ allow_lan: checked })
              }
            />
          </div>
          <Separator />
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-0.5">
              <Label>{t("settings_autoconnect")}</Label>
              <p className="text-xs text-muted-foreground">{t("settings_autoconnect_desc")}</p>
            </div>
            <Switch
              disabled={isUserMode}
              checked={Boolean(settings.auto_connect)}
              onCheckedChange={(checked) =>
                void saveSettings({ auto_connect: checked })
              }
            />
          </div>
          <Separator />
          <div className="space-y-1.5">
            <Label>{t("settings_tun_stack")}</Label>
            <p className="text-xs text-muted-foreground">{t("settings_tun_stack_desc")}</p>
            <Select
              value={settings.tun_stack ?? "mixed"}
              onValueChange={(val) => void saveSettings({ tun_stack: val })}
            >
              <SelectTrigger className="max-w-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="mixed">{t("tun_stack_mixed")}</SelectItem>
                <SelectItem value="system">{t("tun_stack_system")}</SelectItem>
                <SelectItem value="gvisor">{t("tun_stack_gvisor")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <Separator />
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-0.5">
              <Label htmlFor="tun-ipv6-switch">{t("settings_tun_ipv6")}</Label>
              <p className="text-xs text-muted-foreground">{t("settings_tun_ipv6_desc")}</p>
            </div>
            <Switch
              id="tun-ipv6-switch"
              data-testid="settings-tun-ipv6"
              checked={Boolean(settings.tun_ipv6)}
              onCheckedChange={(checked) =>
                void saveSettings({ tun_ipv6: checked })
              }
            />
          </div>
        </CardContent>
      </Card>

      {/* System Proxy Settings */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("settings_proxy_header")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-0.5">
              <Label>{t("settings_auto_proxy")}</Label>
              <p className="text-xs text-muted-foreground">{t("settings_auto_proxy_desc")}</p>
            </div>
            <Switch
              checked={uiSettings.auto_system_proxy}
              onCheckedChange={(checked) =>
                void updateUiSettings({ auto_system_proxy: checked })
              }
            />
          </div>
          <div className="space-y-1.5">
            <Label>{t("settings_proxy_port")}</Label>
            <Input
              value={proxyPort}
              onChange={(e) => setProxyPort(e.target.value)}
              placeholder={t("settings_proxy_port_placeholder")}
              className="max-w-xs font-mono"
            />
            <p className="text-xs text-muted-foreground">{t("settings_proxy_port_desc")}</p>
          </div>
          <div className="space-y-1.5">
            <Label>{t("settings_proxy_bypass")}</Label>
            <Input
              value={proxyBypass}
              onChange={(e) => setProxyBypass(e.target.value)}
              className="font-mono text-xs"
            />
          </div>
          <Button variant="outline" onClick={() => void handleSaveProxy()}>
            {t("btn_save_proxy")}
          </Button>
        </CardContent>
      </Card>

      {/* DNS & Rule-Sets */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("settings_dns")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="space-y-1.5">
            <Label>{t("settings_remote_dns")}</Label>
            <Input value={remoteDns} onChange={(e) => setRemoteDns(e.target.value)} className="font-mono text-xs" />
          </div>
          <div className="space-y-1.5">
            <Label>{t("settings_local_dns")}</Label>
            <Input
              value={localDns}
              onChange={(e) => setLocalDns(e.target.value)}
              placeholder={t("settings_local_dns_placeholder")}
              className="font-mono text-xs"
            />
          </div>
          <div className="space-y-1.5">
            <Label>{t("settings_geoip_url")}</Label>
            <Input value={geoipUrl} onChange={(e) => setGeoipUrl(e.target.value)} className="font-mono text-xs" />
          </div>
          <div className="space-y-1.5">
            <Label>{t("settings_geosite_url")}</Label>
            <Input value={geositeUrl} onChange={(e) => setGeositeUrl(e.target.value)} className="font-mono text-xs" />
          </div>
          <Button variant="outline" onClick={() => void handleSaveDns()}>
            {t("btn_save_dns")}
          </Button>
        </CardContent>
      </Card>
    </>
  );
}
