# Nó Linux da demo: node_exporter + sshd, gerenciados pelo `demo-svc` (não há systemd em
# container). Só para a demo: é o "servidor" onde o painel executa os runbooks.
FROM prom/node-exporter:v1.9.1 AS exporter

FROM alpine:3.21
RUN apk add --no-cache openssh-server openssh-keygen \
 && adduser -D -u 1000 -s /bin/sh obsmap \
 # adduser -D deixa a conta bloqueada ("!"), e o sshd recusa até chave para conta bloqueada.
 # "*" = sem senha válida, mas desbloqueada. Login só por chave.
 && sed -i 's/^obsmap:!:/obsmap:*:/' /etc/shadow \
 && rm -f /etc/ssh/ssh_host_*
COPY --from=exporter /bin/node_exporter /usr/local/bin/node_exporter
COPY sshd_config /etc/ssh/sshd_config
COPY demo-svc.sh /usr/bin/demo-svc
COPY entrypoint.sh /usr/local/bin/demo-node
COPY keygen.sh /usr/local/bin/demo-keygen
# protege contra checkout com CRLF no Windows
RUN sed -i 's/\r$//' /usr/bin/demo-svc /usr/local/bin/demo-node /usr/local/bin/demo-keygen /etc/ssh/sshd_config \
 && chmod 755 /usr/bin/demo-svc /usr/local/bin/demo-node /usr/local/bin/demo-keygen
EXPOSE 22 9100
ENTRYPOINT ["/usr/local/bin/demo-node"]
