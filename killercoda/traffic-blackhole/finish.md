# Done

A Service whose selector matches nothing still exists, still has an address and still
accepts connections, so nothing looks broken until you look at its endpoints. You followed
the traffic from the client to the Service to the pods and found where it stopped.

Alert on a Service with no ready endpoints, and on traffic that drops to zero.
