package dev.fuzegate.domain.release;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.SupportField;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** Phase 12: run sensitivity labels are derived from what was served and only ever grow. */
@Tag("AT-REL-05")
class RunLabelTest {

  private static final Set<ResourceId> A = Set.of(new ResourceId("cust-A"));

  @Test
  void ticketTextRaisesUntrustedContentPersonalDataAndTheTrifecta() {
    RunLabel label =
        RunLabel.forRead(ResourceKind.TICKET, List.of(SupportField.TICKET_MESSAGES), A);
    assertThat(label.dataClasses())
        .containsExactlyInAnyOrder(
            DataClass.SUPPORT_CONTENT, DataClass.CUSTOMER_PII, DataClass.UNTRUSTED_CONTENT);
    assertThat(label.subjects()).isEqualTo(A);
    assertThat(label.trifecta()).isTrue();
  }

  @Test
  void aTypedReferenceRaisesNothing() {
    RunLabel label =
        RunLabel.forRead(
            ResourceKind.TICKET,
            List.of(
                SupportField.CUSTOMER_DISPLAY_NAME_REF, SupportField.ORDER_PAYMENT_INSTRUMENT_REF),
            A);
    assertThat(label).isEqualTo(RunLabel.EMPTY);
    assertThat(label.trifecta()).isFalse();
  }

  @Test
  void structuredOrderFactsArePrivateButNotUntrusted() {
    RunLabel label =
        RunLabel.forRead(
            ResourceKind.ORDER,
            List.of(SupportField.ORDER_STATUS, SupportField.ORDER_REFUNDABLE_REMAINING),
            A);
    assertThat(label.dataClasses()).containsExactly(DataClass.SUPPORT_CONTENT);
    assertThat(label.subjects()).isEmpty();
    assertThat(label.privateData()).isTrue();
    assertThat(label.trifecta()).isFalse();
  }

  @Test
  void aLabelTracksAtMost64SubjectsAndFailsClosed() {
    Set<ResourceId> many = new java.util.HashSet<>();
    for (int i = 0; i < 65; i++) {
      many.add(new ResourceId("cust-" + i));
    }
    assertThatThrownBy(() -> new RunLabel(EnumSet.of(DataClass.CUSTOMER_PII), many))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void aStoredLabelWithAnUnknownClassIsRefused() {
    assertThatThrownBy(() -> RunLabel.of(List.of("NOT_A_CLASS"), List.of()))
        .isInstanceOf(IllegalArgumentException.class);
  }

  /** Joining never lowers: the result covers both inputs, and no join removes anything. */
  @Property
  void joinIsMonotonic(@ForAll("labels") RunLabel a, @ForAll("labels") RunLabel b) {
    RunLabel joined = a.join(b);
    assertThat(joined.covers(a)).isTrue();
    assertThat(joined.covers(b)).isTrue();
    assertThat(joined.join(a)).isEqualTo(joined);
    assertThat(a.join(b)).isEqualTo(b.join(a));
    if (a.trifecta() || b.trifecta()) {
      assertThat(joined.trifecta()).isTrue();
    }
  }

  @Provide
  Arbitrary<RunLabel> labels() {
    Arbitrary<Set<DataClass>> classes = Arbitraries.of(DataClass.class).set().ofMaxSize(7);
    Arbitrary<Set<ResourceId>> subjects =
        Arbitraries.of("cust-A", "cust-B", "cust-C").map(ResourceId::new).set().ofMaxSize(3);
    return classes.flatMap(c -> subjects.map(s -> new RunLabel(c, s)));
  }
}
