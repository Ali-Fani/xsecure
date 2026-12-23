// SPDX-License-Identifier: MIT OR GPL-2.0-or-later

//! Aether identity messages. Reserved: the package that builds this provider fills them in.

use serde::{Deserialize, Serialize};

/// What the user can ask for. No `Debug`: it may carry secrets.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(rename = "AetherAction"))]
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {}

/// What clients may see. Never keys, tokens or licence codes.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(rename = "AetherState"))]
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct State {}
