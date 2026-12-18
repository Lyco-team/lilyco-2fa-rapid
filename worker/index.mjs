// Production entry point: the built worker bundle plus the D1-backed runtime.
import bundle from "./dist/index.js";

export default {
  fetch(request, env) {
    return bundle.fetch(request, env);
  },
};
