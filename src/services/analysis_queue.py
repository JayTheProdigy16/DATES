"""
Analysis Queue for DATES.

Manages a priority queue (new email ingestions) and a backlog queue
(existing unanalyzed tickets). Runs N concurrent async workers that
pull tickets and invoke process_mdr_ticket().
"""

import asyncio
import logging
import os
from datetime import datetime, timezone
from typing import Any, Callable, Coroutine, Dict, Optional

logger = logging.getLogger(__name__)

# Sentinel to tell workers to shut down
_SHUTDOWN = object()


class AnalysisQueue:
    """Two-tier async work queue with concurrent workers and circuit breaker."""

    def __init__(
        self,
        process_fn: Callable[[Dict[str, Any]], Coroutine],
        db_manager,
        *,
        concurrency: int = 5,
        backlog_delay: float = 2.0,
        max_consecutive_failures: int = 3,
        failure_cooldown: float = 300.0,
        audit_logger=None,
    ):
        """
        Args:
            process_fn: async callable that takes a ticket dict and returns a result dict.
                        This is ProductionSecurityAnalyst.process_mdr_ticket.
            db_manager: database manager with get_ticket_by_case_number / get_tickets.
            concurrency: number of parallel workers.
            backlog_delay: seconds to wait between backlog ticket pulls (per worker).
            max_consecutive_failures: failures before a worker enters cooldown.
            failure_cooldown: seconds a worker waits after hitting the failure threshold.
        """
        self.process_fn = process_fn
        self.db_manager = db_manager
        self.audit_logger = audit_logger

        self.concurrency = concurrency
        self.backlog_delay = backlog_delay
        self.max_consecutive_failures = max_consecutive_failures
        self.failure_cooldown = failure_cooldown

        # Priority queue: new tickets from email ingestion (case_number strings)
        self._priority: asyncio.Queue[str] = asyncio.Queue()

        # Backlog queue: existing unanalyzed tickets (case_number strings)
        self._backlog: asyncio.Queue[str] = asyncio.Queue()

        self._workers: list[asyncio.Task] = []
        self._running = False

        # Stats
        self.total_processed = 0
        self.total_failed = 0
        self.total_skipped = 0
        self._in_progress: set[str] = set()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def start(self) -> None:
        self._running = True
        for i in range(self.concurrency):
            task = asyncio.create_task(self._worker(i))
            self._workers.append(task)
        logger.info(f"Analysis queue started with {self.concurrency} workers")

    async def stop(self) -> None:
        self._running = False
        # Push shutdown sentinels so workers unblock
        for _ in self._workers:
            await self._priority.put(_SHUTDOWN)
        for w in self._workers:
            try:
                await asyncio.wait_for(w, timeout=30)
            except (asyncio.CancelledError, asyncio.TimeoutError):
                w.cancel()
        self._workers.clear()
        logger.info("Analysis queue stopped")

    def health(self) -> Dict[str, Any]:
        return {
            "running": self._running,
            "concurrency": self.concurrency,
            "priority_queue_size": self._priority.qsize(),
            "backlog_queue_size": self._backlog.qsize(),
            "in_progress": list(self._in_progress),
            "total_processed": self.total_processed,
            "total_failed": self.total_failed,
            "total_skipped": self.total_skipped,
        }

    # ------------------------------------------------------------------
    # Public: enqueue
    # ------------------------------------------------------------------
    async def enqueue_priority(self, case_number: str) -> None:
        """Push a newly ingested ticket to the front of the line."""
        await self._priority.put(case_number)
        logger.info(f"Priority enqueued: {case_number}")

    def enqueue_priority_sync(self, case_number: str) -> None:
        """Non-async version for callers without an event loop reference."""
        self._priority.put_nowait(case_number)
        logger.info(f"Priority enqueued (sync): {case_number}")

    async def load_backlog(self, limit: Optional[int] = None) -> int:
        """Scan DB for unanalyzed tickets and seed the backlog queue.

        Args:
            limit: max tickets to load. Defaults to ANALYSIS_BACKLOG_LIMIT env var, or 0 (unlimited).

        Returns the number of tickets loaded.
        """
        if limit is None:
            limit = int(os.getenv("ANALYSIS_BACKLOG_LIMIT", "0"))
        fetch_limit = limit if limit > 0 else 10000
        tickets = self.db_manager.get_tickets(
            filters={"unanalyzed": True}, limit=fetch_limit
        )
        count = 0
        for t in tickets:
            cn = t.get("case_number")
            if cn:
                await self._backlog.put(cn)
                count += 1
        logger.info(f"Backlog loaded: {count} unanalyzed tickets")
        return count

    # ------------------------------------------------------------------
    # Worker loop
    # ------------------------------------------------------------------
    async def _worker(self, worker_id: int) -> None:
        consecutive_failures = 0

        # Wait for the event loop / app startup to finish before pulling work
        await asyncio.sleep(10)

        while self._running:
            case_number = None

            try:
                # Priority queue first (non-blocking check)
                try:
                    case_number = self._priority.get_nowait()
                except asyncio.QueueEmpty:
                    pass

                # Fall back to backlog (non-blocking check)
                if case_number is None:
                    try:
                        case_number = self._backlog.get_nowait()
                    except asyncio.QueueEmpty:
                        pass

                # Nothing available — wait briefly on priority queue
                if case_number is None:
                    try:
                        case_number = await asyncio.wait_for(
                            self._priority.get(), timeout=5.0
                        )
                    except asyncio.TimeoutError:
                        continue

                # Shutdown sentinel
                if case_number is _SHUTDOWN:
                    break

                # Skip if another worker is already processing this ticket
                if case_number in self._in_progress:
                    self.total_skipped += 1
                    continue

                # Fetch the ticket
                ticket = self.db_manager.get_ticket_by_case_number(case_number)
                if not ticket:
                    logger.warning(f"Worker {worker_id}: ticket {case_number} not found, skipping")
                    self.total_skipped += 1
                    continue

                # Skip if already analyzed
                if ticket.get("analysis_results"):
                    self.total_skipped += 1
                    continue

                # Process
                self._in_progress.add(case_number)
                logger.info(f"Worker {worker_id}: analyzing {case_number}")

                result = await self.process_fn(ticket)

                status = result.get("status", "unknown")
                if status == "completed":
                    self.total_processed += 1
                    consecutive_failures = 0
                    logger.info(f"Worker {worker_id}: completed {case_number}")
                else:
                    self.total_failed += 1
                    consecutive_failures += 1
                    logger.warning(
                        f"Worker {worker_id}: {case_number} finished with status={status}"
                    )

                self._in_progress.discard(case_number)

                if self.audit_logger:
                    await self.audit_logger.record(
                        event_type="auto_analysis_complete",
                        ticket_id=case_number,
                        status=status,
                        summary=f"Worker {worker_id} finished {case_number}",
                    )

                # Pace backlog processing
                await asyncio.sleep(self.backlog_delay)

            except asyncio.CancelledError:
                break
            except (RuntimeError, OSError, ValueError, KeyError) as exc:
                if case_number and case_number is not _SHUTDOWN:
                    self._in_progress.discard(case_number)
                    self.total_failed += 1
                    consecutive_failures += 1
                logger.exception(f"Worker {worker_id}: error processing {case_number}")

            # Circuit breaker
            if consecutive_failures >= self.max_consecutive_failures:
                logger.error(
                    f"Worker {worker_id}: {consecutive_failures} consecutive failures, "
                    f"cooling down for {self.failure_cooldown}s"
                )
                await asyncio.sleep(self.failure_cooldown)
                consecutive_failures = 0

        logger.info(f"Worker {worker_id} stopped")
