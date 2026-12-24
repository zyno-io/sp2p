// SPDX-License-Identifier: MIT

import { Events } from "@wailsio/runtime";
import * as UI from "../bindings/github.com/zyno-io/sp2p/apps/desktop/internal/service/ui.js";
import * as Native from "../bindings/github.com/zyno-io/sp2p/apps/desktop/native.js";
import type { Api, StateEvent } from "./api";

const STATE_EVENT = "sp2p:state";

export function createWailsApi(): Api {
  return {
    appInfo: () => UI.AppInfo(),
    snapshot: () => UI.Snapshot(),
    onState(cb) {
      return Events.On(STATE_EVENT, (ev) => cb(ev.data as StateEvent));
    },

    openLink: (input) => UI.OpenLink(input),
    retryPreview: (id) => UI.RetryPreview(id),
    acceptLink: (id, previewRev) => UI.AcceptLink(id, previewRev),
    declineLink: (id) => UI.DeclineLink(id),
    cancel: (id) => UI.Cancel(id),
    answerRelay: (id, allow) => UI.AnswerRelay(id, allow),
    approve: (id, allow) => UI.Approve(id, allow),
    dismiss: (id) => UI.Dismiss(id),

    pickFilesAndSend: () => Native.PickFilesAndSend(),
    pickFolderAndSend: () => Native.PickFolderAndSend(),
    pickDestination: (id) => Native.PickDestination(id),
    pasteLink: () => Native.PasteLink(),
    copyLink: (id) => Native.CopyLink(id),
    reveal: (id) => Native.Reveal(id),
    openUpdate: () => Native.OpenUpdate(),
    openPrivacy: () => Native.OpenPrivacy(),
    restartToUpdate: () => Native.RestartToUpdate(),
  };
}
