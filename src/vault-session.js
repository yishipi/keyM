import { wipeBuffer } from './crypto.js';
import { KeyMError } from './input.js';

/** Controls the lifetime of the live data key, including lock requests during pending work. */
export class VaultSession {
  constructor(onChange) {
    this.onChange = onChange;
    this.epoch = 0;
    this.key = null;
    this.minutes = 10;
  }

  get unlocked() { return this.key !== null; }

  assertCurrent(epoch) {
    if (epoch !== this.epoch) this.lockedError();
  }

  requireUnlocked() {
    if (!this.key) this.lockedError();
  }

  lockedError() {
    throw new KeyMError('保险库已锁定，请先输入主密码解锁', { status: 423, code: 'vault_locked' });
  }

  open(key, epoch) {
    this.assertCurrent(epoch);
    wipeBuffer(this.key);
    this.key = key;
    this.activity();
    this.onChange?.(true);
  }

  lock(reason) {
    this.epoch++;
    clearTimeout(this.timer);
    this.deadline = null;
    const wasUnlocked = this.unlocked;
    wipeBuffer(this.key);
    this.key = null;
    if (wasUnlocked) this.onChange?.(false, reason);
  }

  configure(minutes) {
    this.minutes = minutes;
    this.activity();
  }

  activity() {
    if (!this.unlocked) return;
    clearTimeout(this.timer);
    const duration = this.minutes * 60000;
    this.deadline = duration ? Date.now() + duration : null;
    this.timer = duration ? setTimeout(() => this.onTimeout(), duration) : null;
    this.timer?.unref();
  }

  get remainingSeconds() {
    return this.deadline == null ? null : Math.max(0, Math.ceil((this.deadline - Date.now()) / 1000));
  }
}
