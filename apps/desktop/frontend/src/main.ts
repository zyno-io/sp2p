// SPDX-License-Identifier: MIT

import { createWailsApi } from "./api-wails";
import { start } from "./view";

start(createWailsApi());
