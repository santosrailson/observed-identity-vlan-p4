FROM p4lang/p4app:latest
RUN apt-get update 2>/dev/null; pip install mininet 2>/dev/null; true
CMD ["sleep", "infinity"]
