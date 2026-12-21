"""Strict HTTP response framing validation for bounded feed downloads."""
import time


def _values(headers, name):
  getter = getattr(headers, 'getlist', None)
  if callable(getter):
    return getter(name)
  getter = getattr(headers, 'get_all', None)
  if callable(getter):
    values = getter(name)
    return values or []
  value = headers.get(name)
  return [] if value is None else [value]


def response_framing(headers, maximum):
  """Return (mode, length), or None for invalid/ambiguous HTTP framing."""
  lengths = _values(headers, 'Content-Length')
  transfers = _values(headers, 'Transfer-Encoding')
  # Until chunk framing can be validated strictly, reject every transfer coding.
  if transfers:
    return None
  if not lengths:
    return ('eof', None)
  parsed = []
  for raw in lengths:
    for value in raw.split(','):
      value = value.strip()
      if not value or not value.isascii() or not value.isdecimal():
        return None
      number = int(value)
      if number > maximum:
        return None
      parsed.append(number)
  if not parsed or any(value != parsed[0] for value in parsed[1:]):
    return None
  return ('length', parsed[0])


def read_bounded(response, deadline, maximum, read_timeout, set_timeout):
  """Read a fully framed body, bounding bytes and every socket wait."""
  framing = response_framing(response.headers, maximum)
  if framing is None:
    return b''
  mode, expected = framing
  if mode == 'length' and expected == 0:
    return b''
  data = bytearray()
  while True:
    remaining = deadline - time.monotonic()
    if remaining <= 0 or not set_timeout(response, min(read_timeout, remaining)):
      return b''
    amount = min(8192, maximum + 1 - len(data))
    read_once = getattr(response, 'read1', None)
    if callable(read_once):
      chunk = read_once(amount, decode_content=False)
    else:
      chunk = response.read(amount, decode_content=False, cache_content=False)
    if not chunk:
      break
    data.extend(chunk)
    if len(data) > maximum or (expected is not None and len(data) > expected):
      return b''
    if mode == 'length' and len(data) == expected:
      return bytes(data) if time.monotonic() <= deadline else b''
  if time.monotonic() > deadline or (expected is not None and len(data) != expected):
    return b''
  return bytes(data)
