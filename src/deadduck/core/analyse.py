"""Runs one plugin on one stored file, and turns what comes back into checked records."""

import json
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass
from typing import Any

from deadduck.core.model import Artefact, Child, How, Outcome, Run, now
from deadduck.core.plugin import Manifest
from deadduck.core.results import ChildNote, ResultError, check_result
from deadduck.core.store import Store
from deadduck.core.worker import CEILING, Limits, Runner, WorkerError


@dataclass(frozen=True)
class Analysis:
    run: Run
    type: str | None = None
    children: tuple[Child, ...] = ()


class Analyser:
    def __init__(self, runner: Runner, store: Store, ceiling: Limits = CEILING) -> None:
        self.runner = runner
        self._store = store
        self._ceiling = ceiling
        self._images: dict[str, str] = {}

    def stop(self) -> None:
        self.runner.stop()

    def _image_id(self, name: str) -> str:
        """Looked up once, so that everything in one scan uses the same image."""
        if name not in self._images:
            self._images[name] = self.runner.image_id(name)
        return self._images[name]

    def image_id(self, name: str, plugins: Iterable[Manifest]) -> str:
        """The image of one of these plugins, for work that is not a run on a stored file."""
        for plugin in plugins:
            if plugin.name == name:
                return self._image_id(plugin.image)
        raise WorkerError(f"the {name} plugin is not installed")

    def settings(self, manifest: Manifest, options: Mapping[str, Any] | None = None) -> str:
        """Everything that decides a plugin's result besides the file, as canonical JSON."""
        return json.dumps(
            {
                "image": self._image_id(manifest.image),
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
            {
                "contract": manifest.contract,
                "type": artefact.type,
                "limits": asdict(manifest.limits),
                "options": dict(options or {}),
            }
        )
        started = now()
        answer = self.runner.run(
            json.loads(settings)["image"],  # exactly the image that the settings name
            manifest.command,
            self._store.read(artefact.sha256),
            artefact.size,
            self._store.add,
            manifest.limits,
            request,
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
            kept = tuple(Child(file.artefact, file.name, How.EXTRACTED) for file in children)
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
                events=checked.events,
            ),
            type=checked.type,
            children=tuple(
                Child(file.artefact, note.name, note.how)
                for file in children
                for note in [checked.children.get(file.name, ChildNote(file.name, How.EXTRACTED))]
            ),
        )
