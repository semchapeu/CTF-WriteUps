FROM ubuntu:20.04

ENV DEBIAN_FRONTEND=noninteractive

# Update and install necessary packages
RUN apt-get -y update --fix-missing && \
    apt-get -y upgrade && \
    apt-get -y install xinetd \
    apt-get clean && rm -rf /var/lib/apt/lists/*

# Create user and group
RUN groupadd -r pwn && useradd -r -g pwn pwn

# Add files
ADD files/escape/etc/pwn.xinetd /etc/xinetd.d/pwn
ADD files/escape/etc/init.sh /etc/init.sh
ADD files/escape/etc/redir.sh /home/pwn/.redir.sh

# Set permissions
RUN chmod 550 /home/pwn/.redir.sh && \
    chmod 700 /etc/init.sh && \
    chmod 1733 /tmp /var/tmp /dev/shm

# Set working directory and add more files
WORKDIR /home/pwn
ADD files/escape/bin/bin chall
ADD builds/flag flag

# Set permissions for files
RUN chmod 550 chall && chmod 444 flag && \
    chown -R root:pwn /home/pwn

# List directory contents (for debugging purposes)
RUN ls -lh /home/pwn

# Restart xinetd service
RUN service xinetd restart

# Default command
CMD ["/etc/init.sh"]
