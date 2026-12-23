// SPDX-License-Identifier: MIT

import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { useI18n } from "@/i18n";

interface Props {
  onSubmit: (username: string, password: string) => void;
  onCancel: () => void;
}

/** Asks for the username and password an imported `.ovpn` file needs. */
export function OvpnAuthDialog({ onSubmit, onCancel }: Props) {
  const { t } = useI18n();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");

  return (
    <Dialog open onOpenChange={(open) => !open && onCancel()}>
      <DialogContent>
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (username && password) onSubmit(username, password);
          }}
        >
          <DialogHeader>
            <DialogTitle>{t("ovpn_auth_title")}</DialogTitle>
            <DialogDescription>{t("ovpn_auth_desc")}</DialogDescription>
          </DialogHeader>
          <div className="space-y-1.5">
            <Label htmlFor="ovpn-user">{t("ovpn_auth_user")}</Label>
            <Input id="ovpn-user" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="ovpn-pass">{t("ovpn_auth_pass")}</Label>
            <Input id="ovpn-pass" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onCancel}>
              {t("ovpn_auth_cancel")}
            </Button>
            <Button type="submit" disabled={!username || !password}>
              {t("ovpn_auth_submit")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
