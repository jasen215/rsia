<!--
PR title must start with a Conventional Commit prefix and a component scope:
  <type>(<scope>): <summary>
Allowed types: feat, fix, docs, chore, ci, refactor, perf.
Use a lowercase component or area (for example core, daemon, tui, docs), never
a spec, feature, or issue number. The pr-title check enforces this.
-->

## Checklist

- [ ] PR title matches `<type>(<scope>): <summary>`, with a lowercase scope naming the owning component or area

## Summary

<!-- What does this PR do, and why? -->

## Changes

- 

## Testing

- [ ] `just ci` passes
- [ ] `just net-negative` passes (only when touching sandbox or networking)

## Related Issues

<!-- Closes #xxx -->
