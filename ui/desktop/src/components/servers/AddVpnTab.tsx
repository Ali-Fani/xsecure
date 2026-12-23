// SPDX-License-Identifier: MIT

import { useRef, useState } from "react";
import { ClipboardPaste, FileUp, KeyRound, Loader2, Plus, type LucideIcon } from "lucide-react";
import { toast } from "sonner";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { useI18n } from "@/i18n";
import { ipc } from "@/lib/ipc";
import { ADD_FORMS, PROVIDERS, type Draft, type ProviderId, type RegisteredAddForm } from "@/providers";

type Kind = "wireguard" | ProviderId | "links";

/** Providers that fetch or register their own servers: their settings screen is also offered here. */
const SOURCES = PROVIDERS.flatMap((p) =>
  p.settingsTab?.group === "protocols" && p.addDescKey ? [{ id: p.id, tab: p.settingsTab, descKey: p.addDescKey }] : []
);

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
  const busyRef = useRef(false);
  const [dragOver, setDragOver] = useState(false);
  const fileRef = useRef<HTMLInputElement | null>(null);

  const [text, setText] = useState("");
  const [name, setName] = useState("");
  const [drafts, setDrafts] = useState<Record<string, Draft>>(() =>
    Object.fromEntries(ADD_FORMS.map((form) => [form.id, { ...form.initial }]))
  );

  const patchDraft = (id: ProviderId, change: Draft) => {
    setDrafts((prev) => ({
      ...prev,
      [id]: { ...(prev[id] ?? {}), ...change },
    }));
  };

  const tiles: { id: Kind; label: string; desc: string; icon: LucideIcon }[] = [
    { id: "wireguard", label: t("addvpn_wg"), desc: t("addvpn_wg_desc"), icon: KeyRound },
    ...ADD_FORMS.map((form) => ({
      id: form.id as Kind,
      label: t(form.labelKey),
      desc: t(form.descKey),
      icon: form.icon,
    })),
    ...SOURCES.map(({ id, tab, descKey }) => ({ id, label: t(tab.labelKey), desc: t(descKey), icon: tab.icon })),
    { id: "links", label: t("addvpn_links"), desc: t("addvpn_links_desc"), icon: Plus },
  ];

  const activeForm = ADD_FORMS.find((form) => form.id === kind);
  const ActiveFields = activeForm?.Fields;
  const SourcePanel = SOURCES.find((source) => source.id === kind)?.tab.component;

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

  const submitForm = async (form: RegisteredAddForm) => {
    if (busyRef.current) return;
    const label = name.trim();
    if (label && HAS_CONTROL.test(label)) {
      toast.error(t("tor_err_bad_name"));
      return;
    }
    busyRef.current = true;
    setBusy(true);
    try {
      const submission = form.prepare(drafts[form.id] ?? form.initial, label);
      if ("error" in submission) {
        toast.error(t(submission.error));
        return;
      }
      if ("custom" in submission) {
        const id = await ipc.addCustomProfile(submission.custom);
        setName("");
        setDrafts((prev) => ({
          ...prev,
          ...(prev.tor ? { tor: { ...prev.tor, bridges: "" } } : {}),
          ...(prev.openconnect ? { openconnect: { ...prev.openconnect, password: "" } } : {}),
        }));
        await onCustomAdded(id);
      } else {
        // onImportText reports success, duplicates and errors itself.
        if (await onImportText(submission.link)) {
          setName("");
          setDrafts((prev) => ({
            ...prev,
            ...(prev.ikev2 ? { ikev2: { ...prev.ikev2, password: "" } } : {}),
          }));
        }
      }
    } catch (e) {
      toast.error(String(e));
    } finally {
      busyRef.current = false;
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
      <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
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

      {SourcePanel && (
        <div className="space-y-4">
          <SourcePanel />
        </div>
      )}

      <Card className={SourcePanel ? "hidden" : undefined}>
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

          {activeForm && ActiveFields && (
            <div className="space-y-3 max-w-2xl">
              <div className="space-y-1.5">
                <Label>{t("tor_name_label")}</Label>
                <Input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={t(activeForm.nameKey)}
                />
              </div>

              <ActiveFields
                draft={drafts[activeForm.id] ?? activeForm.initial}
                patch={(change) => patchDraft(activeForm.id, change)}
              />

              <Button
                data-testid="addvpn-submit"
                disabled={busy}
                onClick={() => void submitForm(activeForm)}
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
