// SPDX-License-Identifier: GPL-2.0-or-later

//! Aether identities. Reserved: the package that builds this provider replaces this file.

use xsecure_ipc::providers::{ProviderId, aether as ipc};

use super::{Source, SourceCx, SourceError, ViewCx};

pub(crate) struct Aether;

impl Source for Aether {
    type Action = ipc::Action;
    type State = ipc::State;

    const ID: ProviderId = ProviderId::Aether;
    const AVAILABLE: bool = false;

    fn state(_: &ViewCx<'_>) -> Result<Self::State, SourceError> {
        Err(SourceError::Unavailable)
    }

    fn run(_: &SourceCx<'_>, action: Self::Action) -> Result<(), SourceError> {
        match action {}
    }

    fn due(_: &ViewCx<'_>, _: u64) -> Option<Self::Action> {
        None
    }
}
