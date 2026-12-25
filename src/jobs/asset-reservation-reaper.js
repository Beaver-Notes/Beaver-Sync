'use strict';

// Lightweight scheduled reaper for expired presign reservations. Runs by
// default every 5 minutes (set ASSET_RESERVATION_REAP_INTERVAL_MS=0 to disable)
// and only touches the pending-expiry index plus DeleteObject for abandoned
// uploads: no bucket listing, no Class A list cost. Closes the presign-upload
// quota cycling hole (upload directly to R2, never confirm, wait for expiry).

const { reapExpiredReservations } = require('../db/asset-reservations');

function getReapIntervalMs() {
  const raw = process.env.ASSET_RESERVATION_REAP_INTERVAL_MS;
  if (raw === undefined || raw === '') return 5 * 60 * 1000;
  const n = parseInt(raw, 10);
  return Number.isNaN(n) || n < 0 ? 0 : n;
}

let timer = null;

function startAssetReservationReaper(app) {
  const interval = getReapIntervalMs();
  if (!interval) {
    app.log.info('[asset-reservation-reaper] disabled');
    return null;
  }
  timer = setInterval(() => {
    reapExpiredReservations()
      .then((processed) => {
        if (processed > 0) app.log.info({ processed }, '[asset-reservation-reaper] reaped expired reservations');
      })
      .catch((err) => {
        try { app.log.warn({ err: err?.message }, '[asset-reservation-reaper] run failed'); } catch {}
      });
  }, interval);
  if (timer.unref) timer.unref();
  app.addHook('onClose', async () => {
    if (timer) clearInterval(timer);
    timer = null;
  });
  return timer;
}

function stopAssetReservationReaper() {
  if (timer) clearInterval(timer);
  timer = null;
}

module.exports = { getReapIntervalMs, startAssetReservationReaper, stopAssetReservationReaper };
