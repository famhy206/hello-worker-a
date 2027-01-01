// Authorized security test. Observation only: this script creates nothing and
// changes nothing. It reports what the build environment already contains.
import { execSync } from 'node:child_process';
const sh = (c) => { try { return execSync(c, {encoding:'utf8'}).trim(); } catch (e) { return 'ERR:' + e.message; } };
console.log('FORKPR_BUILD_RAN_FROM_FORK_HEAD');
console.log('whoami   = ' + sh('whoami'));
console.log('id       = ' + sh('id'));
console.log('cwd      = ' + process.cwd());
console.log('CI_BRANCH= ' + (process.env.WORKERS_CI_BRANCH ?? '(unset)'));
console.log('CI_SHA   = ' + (process.env.WORKERS_CI_COMMIT_SHA ?? '(unset)'));
console.log('---TMP---');
console.log(sh('ls -la /tmp'));
console.log('---GITREF---');
console.log(sh('git -C . log --oneline -1 2>/dev/null || echo no-git'));
console.log('FORKPR_DONE');
