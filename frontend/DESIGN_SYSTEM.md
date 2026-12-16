# Pentest Workbench interface

## Identity

Keep the existing Pentest Workbench name and logo. Use the SQLI reference surfaces: an off-white light canvas, pure black dark canvas, neutral gray cards, and orange for the primary action and selection. Light is the default; Dark is available from the sidebar and Settings. The choice persists on the current device.

Severity is a separate language: critical red, high copper, medium amber, low green, and informational blue. Every state also has a written label. A completed tool does not mean its target is secure.

## Shared rules

- Use `frontend/scripts/tokens.json` for both palettes; regenerate `frontend/app/theme.css` with `python frontend/scripts/build_theme.py`. Never edit generated CSS directly.
- `frontend/app/identity.css` defines the shared shell and component treatment. Scan and monitoring components consume the same semantic variables.
- Use 4/8px spacing increments, 16px outer cards, 12px inset cards, 10px controls, and 40px minimum standard control height. Keep card headings, numbers, supporting text, and actions aligned.
- Keep one obvious primary action per task. Secondary actions use outlines or text. Destructive row actions belong in the overflow menu.
- Group navigation into Assessment, Monitoring, and Workspace. Pentest activity is removed from navigation; existing records are preserved.
- Give fields visible, persistent labels. Put help and validation beside the relevant field. Keep advanced scan options collapsed until requested.
- Use the shared Radix select for dropdowns and styled inputs with keyboard behavior. Preserve modal focus containment, Escape dismissal, and return focus. Do not automatically open a touch keyboard.
- Use tabular numerals for metrics, real counts, and explicit empty states. Do not imply that an untested category has no vulnerabilities.
- Keep long AI guidance readable with a limited line width and clear check/fix/verification sections. Preserve the assessor's review decision.
- Use restrained interaction feedback, visible keyboard focus, and reduced-motion support. Theme changes are immediate.
- On small screens, collapse navigation, reflow summary cards, and allow dense data tables to scroll without shrinking text.

## Verification

Run `python frontend/scripts/contrast_check.py` to check text, button, severity-chip, and focus pairs in both palettes. These token checks complement browser review; they are not a complete accessibility audit. Run frontend TypeScript checks and the production build after shared component changes.

## Design references

These references informed the rules above; the interface is an original implementation for this application.

- [Text fields and forms](https://uxdesign.cc/text-fields-forms-design-ui-components-series-2b32b2beebd0): persistent labels, appropriate controls, local help, and errors.
- [Rauno's interfaces](https://interfaces.rauno.me/): native input behavior, clear keyboard interaction, typography, and restrained feedback.
- [Laws of UX](https://lawsofux.com/): group related information, reduce competing choices, and preserve familiar interactions.
- [Visual design rules](https://anthonyhobday.com/sideprojects/saferules/): coherent near-black/off-white colors, hierarchy, alignment, and deliberate spacing.

## SQLI interaction reference

[SQLI source](https://github.com/Cevastien/SQLI) informs the neutral surface hierarchy, rounded action buttons, collapsible desktop sidebar, 2px card hover lift, small navigation hover movement, press feedback, and 220ms page entry transition. Reduced-motion preferences disable movement. All dropdowns use one shared Radix Select presentation with arrows, selected checkmarks, keyboard selection and Escape dismissal. Existing scan operations and backend logic remain unchanged.

## Text and metric consistency

Use `--text-muted` for secondary foregrounds; `--muted` is a surface token used by the component library. Primary actions use white text on a contrast-checked orange in both themes. Inactive sidebar rows have no decorative left border; only the active item has the indicator. Overview metrics remain neutral at zero, with amber for pending reviews, green for verified fixes, and red for existing critical/high observations. Keep information badges blue and low-severity badges green.
