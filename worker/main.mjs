// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors

import { EmailMessage } from "cloudflare:email";
import { handleRequest } from "./handler.mjs";

export default {
  fetch(request, env) {
    return handleRequest(request, env, EmailMessage);
  },
};
