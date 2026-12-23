// SPDX-License-Identifier: MIT

export type FieldType =
  | "text"
  | "secret"
  | "multiline"
  | "secretMultiline"
  | "number"
  | "bool"
  | "list"
  | "numbers"
  | "select"
  | "security"
  | "transport";

export interface Field {
  /** Key inside the protocol object; dots reach into nested objects (`awg.jc`). */
  key: string;
  type: FieldType;
  /** Always a string: blank stays "" instead of becoming null. */
  required?: boolean;
  options?: string[];
}

export const text = (key: string, required = false): Field => ({ key, type: "text", required });
export const secret = (key: string, required = false): Field => ({ key, type: "secret", required });
export const num = (key: string): Field => ({ key, type: "number" });
export const bool = (key: string): Field => ({ key, type: "bool" });
export const list = (key: string): Field => ({ key, type: "list" });
export const security: Field = { key: "security", type: "security" };
export const transport: Field = { key: "transport", type: "transport" };
export const login: Field[] = [text("username"), secret("password")];
