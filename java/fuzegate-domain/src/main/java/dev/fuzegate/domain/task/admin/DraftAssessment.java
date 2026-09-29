package dev.fuzegate.domain.task.admin;

import dev.fuzegate.contracts.model.CompletionConditionType;
import dev.fuzegate.contracts.model.CreationChannel;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.schema.WireEnum;
import dev.fuzegate.contracts.task.DestinationRules;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskLineage;
import dev.fuzegate.contracts.task.TaskTerms.CompletionCondition;
import dev.fuzegate.contracts.task.TaskTerms.Provenance;
import dev.fuzegate.contracts.task.TaskTerms.ValidityWindow;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * What a draft still needs before it can become a contract (TINV-10, AT-TASK-21). Missing or
 * ambiguous effect, target or environment information is never guessed: it is listed for a human to
 * clarify. Only a draft with nothing left to clarify is turned into a DRAFT contract version, and
 * that contract still has to pass the template bounds and an authorized activation.
 */
public final class DraftAssessment {

  /** Things a human must clarify. */
  public enum Clarification implements WireEnum {
    /** No operation was stated. */
    EFFECT_MISSING,
    /** An operation is outside the template (the intended effect is unclear). */
    EFFECT_AMBIGUOUS,
    /** No exact resource or bounded selector was stated. */
    TARGET_MISSING,
    /** Targets were mentioned but not resolved to ids, or are of a kind the template excludes. */
    TARGET_AMBIGUOUS,
    /** No environment was stated (never defaulted, least of all to production). */
    ENVIRONMENT_MISSING,
    /** The environment is outside the template. */
    ENVIRONMENT_AMBIGUOUS,
    /** An effect was proposed without destination rules. */
    DESTINATION_MISSING,
    /** No ceilings were stated. */
    CEILINGS_MISSING,
    /** No validity was stated. */
    VALIDITY_MISSING,
    /** No workload was named. */
    WORKLOAD_MISSING,
    /** More scope entries than the template allows. */
    TARGETS_ABOVE_TEMPLATE,
    /** Ceilings above the template's bounds. */
    CEILINGS_ABOVE_TEMPLATE,
    /** A validity window longer than the template allows. */
    VALIDITY_ABOVE_TEMPLATE;
  }

  private DraftAssessment() {}

  public static List<Clarification> assess(TaskDraftProposal draft, TaskTemplate template) {
    List<Clarification> out = new ArrayList<>();
    if (draft.operations().isEmpty()) {
      out.add(Clarification.EFFECT_MISSING);
    } else if (!template.allowedOperations().containsAll(draft.operations())) {
      out.add(Clarification.EFFECT_AMBIGUOUS);
    }
    if (draft.resources().isEmpty()) {
      out.add(Clarification.TARGET_MISSING);
    }
    if (!draft.unresolvedTargets().isEmpty()
        || draft.resources().stream()
            .map(ResourceScope::kind)
            .anyMatch(k -> !template.resourceKinds().contains(k))) {
      out.add(Clarification.TARGET_AMBIGUOUS);
    }
    if (draft.environment().isEmpty()) {
      out.add(Clarification.ENVIRONMENT_MISSING);
    } else if (!template.environments().contains(draft.environment().get())) {
      out.add(Clarification.ENVIRONMENT_AMBIGUOUS);
    }
    boolean effects =
        draft.operations().stream().anyMatch(TaskReviewRequirement.EFFECT_OPERATIONS::contains);
    if (effects && draft.destinations().isEmpty()) {
      out.add(Clarification.DESTINATION_MISSING);
    }
    if (draft.resources().size() > template.maxResources()) {
      out.add(Clarification.TARGETS_ABOVE_TEMPLATE);
    }
    if (draft.ceilings().isEmpty()) {
      out.add(Clarification.CEILINGS_MISSING);
    } else if (!Ceilings.violations(draft.ceilings().get(), template.maxCeilings()).isEmpty()) {
      out.add(Clarification.CEILINGS_ABOVE_TEMPLATE);
    }
    if (draft.validitySeconds().isEmpty()) {
      out.add(Clarification.VALIDITY_MISSING);
    } else if (draft.validitySeconds().get() > template.maxValiditySeconds()) {
      out.add(Clarification.VALIDITY_ABOVE_TEMPLATE);
    }
    if (draft.workloads().isEmpty()) {
      out.add(Clarification.WORKLOAD_MISSING);
    }
    return List.copyOf(out);
  }

  /**
   * The version-1 contract of a fully clarified draft. The template's required obligations are
   * added (never removed); missing completion conditions become human confirmation, the most
   * restrictive choice.
   *
   * @throws IllegalStateException when anything still needs clarification
   */
  public static TaskContract contract(
      TaskDraftProposal draft,
      TaskTemplate template,
      TaskId task,
      TenantId tenant,
      PrincipalId initiatingPrincipal,
      TaskActor author,
      Instant now) {
    return contract(
        draft,
        template,
        task,
        tenant,
        initiatingPrincipal,
        author,
        now,
        new TaskLineage(Optional.empty(), task));
  }

  /**
   * As above, in a given lineage: a successor of a terminal task names it as parent and keeps its
   * root, so aggregate limits keyed by the root lineage carry over (Phase 10).
   */
  public static TaskContract contract(
      TaskDraftProposal draft,
      TaskTemplate template,
      TaskId task,
      TenantId tenant,
      PrincipalId initiatingPrincipal,
      TaskActor author,
      Instant now,
      TaskLineage lineage) {
    if (!assess(draft, template).isEmpty()) {
      throw new IllegalStateException("draft needs clarification");
    }
    CreationChannel channel =
        switch (author.type()) {
          case MODEL, AGENT -> CreationChannel.MODEL_DRAFT;
          case TRUSTED_WORKFLOW -> CreationChannel.TRUSTED_WORKFLOW;
          case AUTHORIZED_HUMAN -> CreationChannel.AUTHORIZED_HUMAN;
          default -> throw new IllegalArgumentException("not a drafting actor");
        };
    // An agent-authored draft is recorded as a model draft; provenance never upgrades it.
    TaskActor recorded =
        author.type() == TaskActorType.AGENT
            ? new TaskActor(TaskActorType.MODEL, author.principal())
            : author;
    List<CompletionCondition> completion =
        draft.completionConditions().isEmpty()
            ? List.of(
                new CompletionCondition(
                    CompletionConditionType.HUMAN_CONFIRMATION, Optional.empty()))
            : draft.completionConditions();
    return new TaskContract(
        task,
        1,
        tenant,
        initiatingPrincipal,
        draft.workloads(),
        lineage,
        draft.environment().orElseThrow(),
        draft.objective(),
        draft.operations(),
        List.of(),
        draft.resources(),
        draft.destinations().orElse(new DestinationRules(List.of(), List.of())),
        draft.ceilings().orElseThrow(),
        template.requiredObligations().stream()
            .filter(o -> draft.operations().contains(o.operation()))
            .toList(),
        new ValidityWindow(now, now.plusSeconds(draft.validitySeconds().orElseThrow())),
        completion,
        new Provenance(
            template.id(), template.version(), template.digest(), recorded, channel, now));
  }
}
