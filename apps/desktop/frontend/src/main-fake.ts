// SPDX-License-Identifier: MIT

import { createFakeApi } from "./api-fake";
import { start } from "./view";

start(createFakeApi(new URLSearchParams(location.search)));
