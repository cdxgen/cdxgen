import mongoose from "mongoose";

export const cars = [{ make: "Toyota", model: "Corolla", year: 2020 }];
export const Movie = mongoose.model("Movie", {});
export const withShow = (query) =>
  query.populate({ path: "show", populate: { path: "movie", model: "Movie" } });
