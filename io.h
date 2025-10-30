#ifndef IO_H
#define IO_H

int dump_data(UrlResource *rsrc, int sock, FILE *out);
int dump_data_ssl(UrlResource *rsrc, mbedtls_ssl_context *ssl, FILE *out);

#endif
