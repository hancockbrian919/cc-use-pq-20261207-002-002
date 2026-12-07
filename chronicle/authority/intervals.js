import { must, numeric } from '../input.js';

const jitter = 2;
const driftPpm = 100;

export function elapsed(start, end) {
  must(Number.isSafeInteger(start) && Number.isSafeInteger(end) && end >= start,
    500, 'MONOTONIC_CLOCK_INVALID');
  return end-start;
}

function margin(duration) {
  return jitter + Math.ceil(duration * driftPpm / 1_000_000);
}

export function evidenceInterval(utc, precision, duration) {
  const padding = margin(duration);
  return { lower:Math.max(0,utc-precision-padding), upper:utc+precision+duration+padding };
}

export function forward(interval, duration) {
  const padding = margin(duration);
  return {
    lower:Math.max(0,interval.lower+duration-padding),
    upper:interval.upper+duration+padding
  };
}

export function arrival(interval, duration) {
  const padding = margin(duration);
  return { lower:Math.max(0,interval.lower-padding),upper:interval.upper+duration+padding };
}

// Conservative elapsed real time between two readings of an independent
// trusted monotonic counter. The counter reports integer ticks with a known
// device error; `periodMs` is its nominal tick period. The counter is only a
// counting witness, not a wall clock, so the result is expressed as a range.
export function counterRange(before, after, periodMs, counterError) {
  numeric(before,'before',0);
  numeric(after,'after',before);
  numeric(periodMs,'periodMs',1,1000);
  numeric(counterError,'counterError',1,2000);
  const ticks = after-before;
  const nominal = ticks*periodMs;
  const lower = Math.max(0, nominal-counterError);
  const upper = nominal+counterError;
  return { lower, upper };
}

// Absolute conservative interval at a later observation: an interval carried
// from an earlier time is shifted forward by the minimum elapsed time and
// widened by the uncertainty in the independent counter. The counter covers
// the whole power-loss gap, so the short-term drift margin is not added again.
export function carry(interval, range) {
  return {
    lower: Math.max(0, interval.lower + range.lower - (range.upper - range.lower)),
    upper: interval.upper + range.upper
  };
}

export function validateInterval(value) {
  numeric(value.lower,'lower',0,8_640_100_000_000_000);
  numeric(value.upper,'upper',value.lower,8_640_100_000_000_000);
  return value;
}

function edges(intervals) {
  const points = new Map();
  for (const item of intervals) {
    const lower = points.get(item.lower) ?? { opens:0,closes:0 };
    lower.opens++;
    points.set(item.lower,lower);
    const upper = points.get(item.upper) ?? { opens:0,closes:0 };
    upper.closes++;
    points.set(item.upper,upper);
  }
  return [...points].sort((a,b)=>a[0]-b[0]);
}

export function quorumEnvelope(intervals, quorum, maxWidth) {
  let count = 0;
  let lower = null;
  let upper = null;
  let highest = 0;
  for (const [point,{opens,closes}] of edges(intervals)) {
    count += opens;
    highest = Math.max(highest,count);
    if (count >= quorum) {
      lower ??= point;
      upper = point;
    }
    count -= closes;
  }
  if (lower === null) return {ok:false,reason:'no_quorum_overlap',highest};
  if (upper-lower > maxWidth) return {ok:false,reason:'interval_too_wide',highest,lower,upper};
  return {ok:true,lower,upper,highest};
}
