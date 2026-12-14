export const DEMO_NPM_VULNERABLE_FILENAME = 'package-lock.json';

export const DEMO_NPM_VULNERABLE_LOCKFILE = JSON.stringify(
  {
    name: 'lockprism-demo-api',
    version: '1.4.0',
    lockfileVersion: 3,
    requires: true,
    packages: {
      '': {
        name: 'lockprism-demo-api',
        version: '1.4.0',
        license: 'MIT',
        dependencies: {
          '@fastify/ajv-compiler': '^3.6.0',
          archiver: '^5.3.2',
          express: '^4.21.2',
        },
        devDependencies: {
          vitest: '^3.1.3',
        },
      },
      'node_modules/@fastify/ajv-compiler': {
        version: '3.6.0',
        resolved: 'https://registry.npmjs.org/@fastify/ajv-compiler/-/ajv-compiler-3.6.0.tgz',
        integrity:
          'sha512-Hfc2fvoFplm3drpjGckjiMdnVzu8XpgWcMU2sTZkT83tERWoqd7UsEU6fS3ZRFA9FxdVttRWXE2/dExvIV18sg==',
        license: 'MIT',
        dependencies: {
          ajv: '^8.17.1',
          semver: '^7.6.3',
        },
      },
      'node_modules/accepts': {
        version: '1.3.8',
        resolved: 'https://registry.npmjs.org/accepts/-/accepts-1.3.8.tgz',
        integrity:
          'sha512-Ofo7xTIiA58I6D3UdKna4ebQOYLSMaPBO3+PFn6qYIq3twpChlpE3zVCOQqVvCiCuiYjbhzG3j7Ai6xAt6QhRg==',
        license: 'MIT',
        dependencies: {
          negotiator: '0.6.3',
        },
      },
      'node_modules/ajv': {
        version: '8.17.1',
        resolved: 'https://registry.npmjs.org/ajv/-/ajv-8.17.1.tgz',
        integrity:
          'sha512-FBdPQBicO9uqrtXwLdoMMZ8sDrVU+WXhn8WlGEA8SGqojknxdvinwslt0SiClEfx9tJXuWiHxmzXhb1rqRmR7Q==',
        license: 'MIT',
        dependencies: {
          'fast-uri': '^3.0.1',
        },
      },
      'node_modules/archiver': {
        version: '5.3.2',
        resolved: 'https://registry.npmjs.org/archiver/-/archiver-5.3.2.tgz',
        integrity:
          'sha512-64Ku0HGRZ2m4cju/LbfEJb/+J987YcM8Us/sO8DDjz9ndeFmLZP7LEiD2vlPQFO1dG1gyI3kU04OOnSQK0d9fQ==',
        license: 'MIT',
        dependencies: {
          async: '^2.6.4',
          'make-dir': '^3.1.0',
        },
      },
      'node_modules/async': {
        version: '2.6.4',
        resolved: 'https://registry.npmjs.org/async/-/async-2.6.4.tgz',
        integrity:
          'sha512-q2ROiwZNcnUhoKlI6aPkb26mWpWqnhSaZKzrB5DMeNLSVVGbDmg0DwjXhHZQi3dzCGCTs8EGP0ZlmoXwDWWqWw==',
        license: 'MIT',
        dependencies: {
          lodash: '^4.17.14',
        },
      },
      'node_modules/express': {
        version: '4.21.2',
        resolved: 'https://registry.npmjs.org/express/-/express-4.21.2.tgz',
        integrity:
          'sha512-78Rtha5E0q7lqROXa5yK0lFuaAyCNAHyXfKEgfdluSRrKig9V+LQjtW2jsnLo/8EB5ifOukybSlSEXFtVSqxGQ==',
        license: 'MIT',
        dependencies: {
          accepts: '~1.3.8',
          semver: '^7.6.3',
        },
      },
      'node_modules/fast-uri': {
        version: '3.1.8',
        resolved: 'https://registry.npmjs.org/fast-uri/-/fast-uri-3.1.8.tgz',
        integrity:
          'sha512-8jGhwvU4qgN1uSW68NibStelB+r9J2zSff+UEs3zjIeZk8N+vD/e2ejpT+9mLCuwJZgV/iw905m4L4ZQrmzZjg==',
        license: 'BSD-3-Clause',
      },
      'node_modules/lodash': {
        version: '4.17.15',
        resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz',
        integrity:
          'sha512-ToeXldQetrktNSLQPuNpi//U1JJ50bRqetTjE6ASu8JUshWJocctij6xAN6HI2Usjyh3a/UMruFwNX8+nCwPbw==',
        license: 'MIT',
      },
      'node_modules/make-dir': {
        version: '3.1.0',
        resolved: 'https://registry.npmjs.org/make-dir/-/make-dir-3.1.0.tgz',
        integrity:
          'sha512-8P2ZnHcJvsjzAs2iONXFJBTHNtpGTTCk6AIpQewioY4vv+TP6mboH0M0icMBCcDo+67jBIa5YpObdtDqoocKKw==',
        license: 'MIT',
        dependencies: {
          semver: '^6.0.0',
        },
      },
      'node_modules/make-dir/node_modules/semver': {
        version: '6.3.1',
        resolved: 'https://registry.npmjs.org/semver/-/semver-6.3.1.tgz',
        integrity:
          'sha512-SAFy7XXld/+hkryHVnTpVTUu9tRbpnAHn+3SU4p1xkAAGa84T43/4OWOJHNZSb7r5G1FRhO+R6KrlAaABTnKHQ==',
        license: 'ISC',
      },
      'node_modules/negotiator': {
        version: '0.6.3',
        resolved: 'https://registry.npmjs.org/negotiator/-/negotiator-0.6.3.tgz',
      },
      'node_modules/semver': {
        version: '7.6.3',
        resolved: 'https://registry.npmjs.org/semver/-/semver-7.6.3.tgz',
        integrity:
          'sha512-78L8GUmHBY1B5u6cHP5VdH/RoVks7Oiw8LRc6hpI1qLFY8RrEx8SZaLGZRRHduWjubYvBj9CMOawQM3Y7J1/HQ==',
        license: 'ISC',
      },
      'node_modules/tinybench': {
        version: '2.9.0',
        resolved: 'https://registry.npmjs.org/tinybench/-/tinybench-2.9.0.tgz',
        integrity:
          'sha512-cAougRJC2h+ZAWEoP4ti68APPHmh29B4A5ZxI1yC7atRzsgh1HnGJ/QeAab5Hp3oYCQYWXxcES7Hg3nkbBpxug==',
        dev: true,
        license: 'MIT',
      },
      'node_modules/vitest': {
        version: '3.1.3',
        resolved: 'https://registry.npmjs.org/vitest/-/vitest-3.1.3.tgz',
        integrity:
          'sha512-qRuMjHlg5uW1/hHtoSzvbXdVcSeM5E85PYxhC2HrvdIO0YEsifpVzaWHYZTuYhi4o7IR2fklYNpTHUL4LUtB3Q==',
        dev: true,
        license: 'MIT',
        dependencies: {
          tinybench: '^2.9.0',
        },
      },
    },
  },
  null,
  2,
);
