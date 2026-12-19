"""
Live watch: follow a log file while other programs keep adding lines to it.

It works like the Linux command `tail -f`, but we call it again and again
(polling) from the GUI timer:

    watcher = LogWatcher("auth.log")      # remembers how much was already read
    new_lines = watcher.poll()            # only the lines added since the last call

Why not just re-import the whole file every time?
  * it would be slow for big files, and
  * we remember the position (offset), so every line is read exactly once.
"""

import os


class LogWatcher:
    def __init__(self, file_path, from_start=False):
        """
        from_start=False -> only lines added AFTER the watcher was created
        from_start=True  -> also the lines that are already in the file
        """
        if not os.path.isfile(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")
        self.file_path = file_path
        self._offset = 0 if from_start else os.path.getsize(file_path)
        self._pending = b""          # last line that is not finished yet (no newline)

    def poll(self):
        """Return a list of NEW complete lines (strings). Empty list if nothing new."""
        try:
            size = os.path.getsize(self.file_path)
        except OSError:              # file briefly missing (e.g. during log rotation)
            return []

        if size < self._offset:      # file became smaller -> it was rotated/emptied
            self._offset = 0
            self._pending = b""
        if size == self._offset:
            return []

        with open(self.file_path, "rb") as f:
            f.seek(self._offset)
            data = f.read(size - self._offset)
        self._offset += len(data)

        # A writer may be in the middle of a line. Keep the unfinished part and
        # complete it in the next poll, so we never parse half a line.
        parts = (self._pending + data).split(b"\n")
        self._pending = parts.pop()  # "" if data ended with a newline

        return [p.decode("utf-8", errors="replace").rstrip("\r")
                for p in parts if p.strip()]
