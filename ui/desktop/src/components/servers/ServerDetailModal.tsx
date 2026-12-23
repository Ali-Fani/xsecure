// SPDX-License-Identifier: MIT

import { useEffect, useState } from "react";
import { Eye, EyeOff, Pencil } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Switch } from "@/components/ui/switch";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { useI18n } from "@/i18n";
import { ipc, type ProfileData, type ProfileDetail } from "@/lib/ipc";
import {
  PROTOCOL_FIELDS,
  VARIANTS,
  blankVariant,
  fromInput,
  readPath,
  tidy,
  toInput,
  variantName,
  writePath,
  type Field,
} from "./profile-fields";

interface Props {
  /** The server to show; null keeps the dialog closed. */
  profileId: string | null;
  onClose: () => void;
  onSaved: (id: string) => void | Promise<void>;
}

/** Shows one server's settings, read-only until "Edit". Settings include secrets: never log them. */
export function ServerDetailModal({ profileId, onClose, onSaved }: Props) {
  const { t } = useI18n();
  const [detail, setDetail] = useState<ProfileDetail | null>(null);
  const [draft, setDraft] = useState<ProfileData | null>(null);
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [shown, setShown] = useState<Record<string, boolean>>({});

  useEffect(() => {
    setDetail(null);
    setDraft(null);
    setEditing(false);
    setShown({});
    if (!profileId) return;
    let stale = false;
    ipc
      .getProfile(profileId)
      .then((d) => {
        if (stale) return;
        setDetail(d);
        setDraft(d.profile);
      })
      .catch((e) => {
        toast.error(String(e));
        onClose();
      });
    return () => {
      stale = true;
    };
    // `onClose` is recreated on every parent render; reloading on that would drop the edits.
  }, [profileId]);

  if (!profileId || !detail || !draft) return null;

  const kind = Object.keys(draft.protocol)[0];
  const settings = draft.protocol[kind];
  const setSettings = (next: Record<string, unknown>) => setDraft({ ...draft, protocol: { [kind]: next } });
  // OpenVPN's address lives in the config text; the service reads it back on save.
  const addressInConfig = kind === "OpenVpn";

  const save = async () => {
    setBusy(true);
    try {
      const copy = detail.managed;
      const profile = tidy(draft) as ProfileData;
      if (copy && profile.name === detail.profile.name) profile.name = `${profile.name} (${t("server_copy_suffix")})`;
      const id = await ipc.updateProfile(profileId, profile, copy);
      toast.success(t("server_saved"));
      await onSaved(id);
      onClose();
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  };

  const row = (field: Field, value: unknown, onChange: (v: unknown) => void, path: string) => {
    const id = `server-${path}`;
    const label = t(`field_${field.key.replace("awg.", "awg_")}`);
    const hidden = (field.type === "secret" || field.type === "secretMultiline") && !shown[path];
    const eye = (field.type === "secret" || field.type === "secretMultiline") && (
      <Button
        type="button"
        variant="ghost"
        size="icon"
        aria-label={`${hidden ? t("server_show") : t("server_hide")} ${label}`}
        onClick={() => setShown((s) => ({ ...s, [path]: !s[path] }))}
      >
        {hidden ? <Eye className="h-4 w-4" /> : <EyeOff className="h-4 w-4" />}
      </Button>
    );
    let control;
    if (field.type === "bool") {
      control = <Switch id={id} checked={value === true} disabled={!editing} onCheckedChange={onChange} />;
    } else if (field.type === "select") {
      control = (
        <Select value={String(value)} disabled={!editing} onValueChange={onChange}>
          <SelectTrigger id={id}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {field.options!.map((o) => (
              <SelectItem key={o} value={o}>
                {o}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      );
    } else if (field.type === "list" || field.type === "multiline" || field.type === "secretMultiline") {
      control = hidden ? (
        <Input id={id} type="password" value={toInput(value) ? "••••••••" : ""} readOnly />
      ) : (
        <Textarea
          id={id}
          className="font-mono text-xs"
          rows={field.type === "list" ? 3 : 8}
          value={toInput(value)}
          readOnly={!editing}
          spellCheck={false}
          onChange={(e) => onChange(fromInput(field, e.target.value))}
        />
      );
    } else {
      control = (
        <Input
          id={id}
          type={hidden ? "password" : "text"}
          inputMode={field.type === "number" ? "numeric" : undefined}
          autoComplete="off"
          spellCheck={false}
          value={toInput(value)}
          readOnly={!editing}
          onChange={(e) => onChange(fromInput(field, e.target.value))}
        />
      );
    }
    return (
      <div key={path} className="space-y-1.5">
        <Label htmlFor={id}>{label}</Label>
        <div className="flex items-start gap-1">
          <div className="flex-1 min-w-0">{control}</div>
          {eye}
        </div>
      </div>
    );
  };

  const variantRows = (field: Field, group: "security" | "transport") => {
    const value = readPath(settings, field.key);
    const name = variantName(value);
    const inner = typeof value === "string" ? {} : (value as Record<string, Record<string, unknown>>)[name];
    return (
      <div key={field.key} className="space-y-3 rounded-md border p-3">
        {row(
          { key: group, type: "select", options: Object.keys(VARIANTS[group]) },
          name,
          (v) => v !== name && setSettings(writePath(settings, field.key, blankVariant(group, String(v)))),
          field.key
        )}
        {(VARIANTS[group][name] ?? []).map((f) =>
          row(
            f,
            inner[f.key],
            (v) => setSettings(writePath(settings, field.key, { [name]: { ...inner, [f.key]: v } })),
            `${field.key}-${f.key}`
          )
        )}
      </div>
    );
  };

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{detail.profile.name}</DialogTitle>
          <DialogDescription>{detail.managed ? t("server_managed_hint") : t("server_edit_hint")}</DialogDescription>
        </DialogHeader>
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            void save();
          }}
        >
          {row({ key: "name", type: "text", required: true }, draft.name, (v) => setDraft({ ...draft, name: String(v) }), "name")}
          {!addressInConfig && (
            <div className="grid grid-cols-[1fr_7rem] gap-2">
              {row({ key: "server", type: "text", required: true }, draft.server, (v) => setDraft({ ...draft, server: String(v) }), "server")}
              {row({ key: "port", type: "number" }, draft.port, (v) => setDraft({ ...draft, port: Number(v ?? 0) }), "port")}
            </div>
          )}
          {(PROTOCOL_FIELDS[kind] ?? []).map((field) =>
            field.type === "security" || field.type === "transport"
              ? variantRows(field, field.type)
              : row(field, readPath(settings, field.key), (v) => setSettings(writePath(settings, field.key, v)), field.key)
          )}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>
              {editing ? t("server_cancel") : t("server_close")}
            </Button>
            {editing ? (
              <Button type="submit" disabled={busy}>
                {detail.managed ? t("server_save_copy") : t("server_save")}
              </Button>
            ) : (
              <Button type="button" onClick={(e) => { e.preventDefault(); setEditing(true); }}>
                <Pencil className="h-4 w-4" />
                {t("server_edit")}
              </Button>
            )}
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
