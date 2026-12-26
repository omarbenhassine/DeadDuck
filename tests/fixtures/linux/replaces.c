/* A library with the shape of one that hides files. Its functions do nothing. */
extern void *dlsym(void *, const char *);
void *readdir(void *folder) { return dlsym(folder, "readdir"); }
