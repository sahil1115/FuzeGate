package dev.fuzegate.broker.action;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** Plan PHASE 4 (FG-005): the scan window walks page by page and restarts after a short page. */
@Tag("AT-PLAN-04")
class ScanWindowTest {

  @Test
  void fullPagesAdvanceAndAShortPageRestarts() {
    ScanWindow window = new ScanWindow();
    assertThat(window.offset()).isZero();
    window.scanned(50, 50);
    assertThat(window.offset()).isEqualTo(50);
    window.scanned(50, 50);
    assertThat(window.offset()).isEqualTo(100);
    window.scanned(7, 50);
    assertThat(window.offset()).isZero();
    window.scanned(0, 50);
    assertThat(window.offset()).isZero();
  }
}
