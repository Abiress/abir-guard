import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  stages: [
    { duration: '30s', target: 10 },
    { duration: '1m', target: 50 },
    { duration: '30s', target: 0 },
  ],
  thresholds: {
    http_req_duration: ['p(95)<1000'],
    http_req_failed: ['rate<0.05'],
  },
};

const BASE_URL = __ENV.ABIR_GUARD_URL || 'https://127.0.0.1:8443';
const API_TOKEN = __ENV.ABIR_GUARD_TOKEN || 'replace-with-staging-token';

export default function () {
  const res = http.post(
    `${BASE_URL}/v1/vault/protect`,
    JSON.stringify({ data: 'test-payload' }),
    {
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${API_TOKEN}`,
      },
    },
  );
  check(res, {
    'status is 200 or 429': (r) => r.status === 200 || r.status === 429,
  });
  sleep(1);
}
