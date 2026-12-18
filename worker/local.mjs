// Only wrangler.local.json points to this entry. Never bundled in production.
import { serve } from "./runtime.mjs";
export default {
  fetch(request, env) {
    return serve(request, env, () => "local/developer");
  },
};
