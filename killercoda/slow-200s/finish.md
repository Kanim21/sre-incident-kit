# Done

Latency is a symptom of its own: a service can answer 200 to every request and still be
broken for its users. You measured the slowest request, split the time between the two
services, and removed the change that added it.

Alert on latency (a percentile or a latency SLO), not only on errors.
