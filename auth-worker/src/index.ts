import { handleRequest, type Env } from './handler';

export type { Env };

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    return handleRequest(request, env, fetch);
  },
};
