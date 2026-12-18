owner: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true }
// Eski global unique yerine:
// bookSchema.index({ owner: 1, title: 1, author: 1 }, { unique: true });