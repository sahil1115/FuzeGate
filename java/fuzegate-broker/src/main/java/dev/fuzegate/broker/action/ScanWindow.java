package dev.fuzegate.broker.action;

/**
 * Where the next page of a repeated oldest-first scan starts (plan PHASE 4). A full page moves the
 * window on by one page; a short page means the end was reached, so the next scan starts again at
 * the oldest row. Rows that leave the scanned set only move later rows earlier, so every waiting
 * row is visited within a bounded number of scans. Used by one worker thread at a time.
 */
final class ScanWindow {

  private int offset;

  /** Rows to skip in the next scan. */
  int offset() {
    return offset;
  }

  /** Records that a scan with {@code limit} returned {@code returned} rows. */
  void scanned(int returned, int limit) {
    offset = returned < limit ? 0 : Math.addExact(offset, limit);
  }
}
