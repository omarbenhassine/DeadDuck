"""Runs one plugin on one stored file, and turns what comes back into checked records."""

import json
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from typing import Any

from deadduck.core.model import Appearance, Artefact, How, Outcome, Run, now
from deadduck.core.plugin import Manifest
from deadduck.core.results import ChildNote, ResultError, check_result
from deadduck.core.store import Store
from deadduck.core.worker import Limits, Runner


@dataclass(frozen=True)
class Child:
    artefact: Artefact
    appearance: Appearance


@dataclass(frozen=True)
class Analysis:
    run: Run
    type: str | None = None
    children: tuple[Child, ...] = ()


class Analyser:
    def __init__(self, runner: Runner, store: Store, ceiling: Limits) -> None:
        self._runner = runner
        self._store = store
        self._ceiling = ceiling

    def settings(self, manifest: Manifest, options: Mapping[str, Any] | None = None) -> str:
        """Everything that decides a plugin's result besides the file, as canonical JSON."""
        return json.dumps(
            {
                "image": self._runner.image_id(manifest.image),
                "limits": asdict(manifest.limits),
                "options": dict(options or {}),
            },
            sort_keys=True,
        )

    def run(
        self, manifest: Manifest, artefact: Artefact, options: Mapping[str, Any] | None = None
    ) -> Analysis:
        manifest.check_limits(self._ceiling)
        settings = self.settings(manifest, options)
        request = json.dumps(
            {"contract": manifest.contract, "type": artefact.type, "options": dict(options or {})}
        )
        started = now()
        answer = self._runner.run(
            json.loads(settings)["image"],  # exactly the image that the settings name
            [*manifest.command, request],
            self._store.read(artefact.sha256),
            artefact.size,
            self._store.add,
            manifest.limits,
        )

        def record(outcome: Outcome, message: str, **found: Any) -> Run:
            return Run(
                artefact=artefact.sha256,
                plugin=manifest.name,
                plugin_version=manifest.version,
                settings=settings,
                outcome=outcome,
                message=message,
                seconds=answer.seconds,
                started=started,
                **found,
            )

        children = answer.files if "artefact" in manifest.produces else ()
        if answer.outcome not in (Outcome.OK, Outcome.INCOMPLETE):
            # Files it saved before it stopped are real, so they still get analysed.
            kept = tuple(_child(artefact, file.name, None, file.artefact) for file in children)
            return Analysis(record(answer.outcome, answer.message), children=kept)
        try:
            checked = check_result(answer.result, manifest, artefact.sha256, artefact.size)
        except ResultError as error:
            # A run cut off at a limit may never have sent its result.
            message = answer.message or f"the plugin's result was refused: {error}"
            return Analysis(record(Outcome.FAILED, message))

        problems = [text for text in (answer.message, checked.incomplete) if text]
        if checked.dropped:
            problems.append(
                f"{len(checked.dropped)} unusable results were dropped, the first because of its "
                + checked.dropped[0]
            )
        return Analysis(
            run=record(
                Outcome.INCOMPLETE if problems else Outcome.OK,
                "; ".join(problems),
                findings=checked.findings,
                indicators=checked.indicators,
                facts=checked.facts,
            ),
            type=checked.type,
            children=tuple(
                _child(artefact, file.name, checked.children.get(file.name), file.artefact)
                for file in children
            ),
        )


def _child(parent: Artefact, path: str, note: ChildNote | None, artefact: Artefact) -> Child:
    note = note or ChildNote(path, How.EXTRACTED)
    return Child(artefact, Appearance(artefact.sha256, note.name, parent.sha256, note.how))
