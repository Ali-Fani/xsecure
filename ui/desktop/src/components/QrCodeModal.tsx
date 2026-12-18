// SPDX-License-Identifier: MIT

import { useEffect, useState } from "react";
import QRCode from "qrcode";
import { Copy, Check } from "lucide-react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/i18n";
import { formatTemplate } from "@/lib/format";
import { toast } from "sonner";

export function QrCodeModal({
  open,
  onOpenChange,
  title,
  link,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  link: string;
}) {
  const { t } = useI18n();
  const [dataUrl, setDataUrl] = useState<string>("");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!open || !link) {
      setDataUrl("");
      return;
    }
    let active = true;
    QRCode.toDataURL(link, {
      width: 240,
      margin: 2,
      color: { dark: "#0f172a", light: "#ffffff" },
    })
      .then((url) => {
        if (active) setDataUrl(url);
      })
      .catch(() => {
        if (active) setDataUrl("");
      });
    return () => {
      active = false;
    };
  }, [link, open]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(link);
      setCopied(true);
      toast.success(formatTemplate(t("profiles_copied_link"), title));
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      toast.error(t("profiles_clipboard_empty"));
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-sm">
        <DialogHeader>
          <DialogTitle>{formatTemplate(t("profiles_qr_named"), title)}</DialogTitle>
          <DialogDescription className="truncate font-mono text-xs">
            {link.slice(0, 64)}…
          </DialogDescription>
        </DialogHeader>
        <div className="flex flex-col items-center justify-center rounded-xl border bg-white p-4">
          {dataUrl ? (
            <img
              src={dataUrl}
              alt={formatTemplate(t("profiles_qr_named"), title)}
              className="h-56 w-56 object-contain"
            />
          ) : (
            <div className="h-56 w-56 flex items-center justify-center text-xs text-slate-500">
              QR…
            </div>
          )}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={handleCopy}>
            {copied ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
            {t("btn_copy_link")}
          </Button>
          <Button onClick={() => onOpenChange(false)}>{t("profiles_close")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
